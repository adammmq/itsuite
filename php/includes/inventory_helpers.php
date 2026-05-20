<?php
/**
 * Inventory helpers: sync product_inventory rows with category.tracks_inventory.
 */

/**
 * Whether a category name has inventory tracking enabled.
 */
function categoryTracksInventoryByName(PDO $db, string $catName): bool
{
    if ($catName === '') {
        return false;
    }
    try {
        $st = $db->prepare('SELECT COALESCE(tracks_inventory, 0) AS ti FROM categories WHERE cat_name = ? LIMIT 1');
        $st->execute([$catName]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        return $row && (int) $row['ti'] === 1;
    } catch (PDOException $e) {
        return false;
    }
}

/**
 * Insert product_inventory rows (quantity 0) for all products in this category name. Idempotent.
 */
function backfillProductInventoryForCategory(PDO $db, string $catName): void
{
    if ($catName === '') {
        return;
    }
    $sql = 'INSERT INTO product_inventory (product_id, quantity, updated_at)
            SELECT p.id, 0, NOW() FROM products p
            WHERE p.item_category = ?
            ON DUPLICATE KEY UPDATE product_id = product_id';
    $db->prepare($sql)->execute([$catName]);
}

/**
 * Ensure a single product has a product_inventory row if its category tracks inventory.
 */
function ensureProductInventoryForProduct(PDO $db, int $productId): void
{
    if ($productId <= 0) {
        return;
    }
    $st = $db->prepare(
        'SELECT COALESCE(c.tracks_inventory, 0) AS ti
         FROM products p
         LEFT JOIN categories c ON c.cat_name = p.item_category
         WHERE p.id = ? LIMIT 1'
    );
    $st->execute([$productId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!$row || (int) $row['ti'] !== 1) {
        return;
    }
    $ins = $db->prepare(
        'INSERT INTO product_inventory (product_id, quantity, updated_at) VALUES (?, 0, NOW())
         ON DUPLICATE KEY UPDATE product_id = product_id'
    );
    $ins->execute([$productId]);
}

/**
 * True if product is in a category with tracks_inventory = 1.
 */
function productIsInventoryEligible(PDO $db, int $productId): bool
{
    if ($productId <= 0) {
        return false;
    }
    $st = $db->prepare(
        'SELECT 1 FROM products p
         INNER JOIN categories c ON c.cat_name = p.item_category AND COALESCE(c.tracks_inventory, 0) = 1
         WHERE p.id = ? LIMIT 1'
    );
    $st->execute([$productId]);
    return (bool) $st->fetchColumn();
}

/**
 * Whether inventory_movements.movement_type ENUM includes 'sale' (older DBs may lack it — run database/inventory_movements_enum_sale.sql).
 */
function inventoryMovementsEnumHasSale(PDO $db): bool
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    try {
        $st = $db->prepare(
            'SELECT COLUMN_TYPE FROM INFORMATION_SCHEMA.COLUMNS
             WHERE TABLE_SCHEMA = DATABASE()
               AND TABLE_NAME = ?
               AND COLUMN_NAME = ?
             LIMIT 1'
        );
        $st->execute(['inventory_movements', 'movement_type']);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row || empty($row['COLUMN_TYPE'])) {
            return $cached = false;
        }
        $ct = (string) $row['COLUMN_TYPE'];

        return $cached = (preg_match("/'sale'/", $ct) === 1);
    } catch (Throwable $e) {
        return $cached = false;
    }
}

/**
 * Deduct stock for each inventory-tracked product in a sale. Call inside an open DB transaction.
 * Quantities are summed when the same product appears on multiple lines.
 *
 * @param array $items List of rows with product_id and quantity (int)
 * @return string|null Error message, or null on success
 */
function applyInventoryDeductionsForSale(PDO $db, array $items, string $reasonBase, ?int $userId): ?string
{
    $byProduct = [];
    foreach ($items as $item) {
        $pid = (int) ($item['product_id'] ?? 0);
        $q = (int) ($item['quantity'] ?? 0);
        if ($pid <= 0 || $q <= 0) {
            continue;
        }
        $byProduct[$pid] = ($byProduct[$pid] ?? 0) + $q;
    }
    ksort($byProduct, SORT_NUMERIC);

    foreach ($byProduct as $productId => $needQty) {
        if (!productIsInventoryEligible($db, $productId)) {
            continue;
        }

        ensureProductInventoryForProduct($db, $productId);

        $lock = $db->prepare('SELECT quantity FROM product_inventory WHERE product_id = ? FOR UPDATE');
        $lock->execute([$productId]);
        $row = $lock->fetch(PDO::FETCH_ASSOC);
        $qtyBefore = $row ? (float) $row['quantity'] : 0.0;

        if ($needQty > $qtyBefore + 0.0005) {
            $availStr = rtrim(rtrim(sprintf('%.3f', $qtyBefore), '0'), '.');

            return "Insufficient stock for product #{$productId}: need {$needQty}, available {$availStr}.";
        }

        $qtyAfter = round($qtyBefore - $needQty, 3);
        if ($qtyAfter < 0) {
            $qtyAfter = 0.0;
        }

        $reason = $reasonBase;
        if (strlen($reason) > 500) {
            $reason = function_exists('mb_substr')
                ? mb_substr($reason, 0, 497, 'UTF-8') . '...'
                : substr($reason, 0, 497) . '...';
        }

        $movementType = inventoryMovementsEnumHasSale($db) ? 'sale' : 'remove';

        $db->prepare(
            'INSERT INTO inventory_movements (product_id, qty_before, qty_after, reason, movement_type, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, NOW())'
        )->execute([$productId, $qtyBefore, $qtyAfter, $reason, $movementType, $userId]);

        $db->prepare('UPDATE product_inventory SET quantity = ?, updated_at = NOW() WHERE product_id = ?')
            ->execute([$qtyAfter, $productId]);
    }

    return null;
}
