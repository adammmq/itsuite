<?php
/**
 * Audit Log Page
 *
 * Displays system audit logs with search, filtering, and pagination.
 */
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';
require_once __DIR__ . '/../php/includes/single_session.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!itsuiteSingleSessionIsCurrentValid()) {
    itsuiteSingleSessionDestroyCurrentSession();
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!isCurrentUserAdmin()) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

$db = Database::getInstance()->getConnection();

$dateFrom = isset($_GET['date_from']) ? trim((string) $_GET['date_from']) : '';
$dateTo = isset($_GET['date_to']) ? trim((string) $_GET['date_to']) : '';
if ($dateFrom !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom)) {
    $dateFrom = '';
}
if ($dateTo !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo)) {
    $dateTo = '';
}

// Fetch audit logs with optional date range filter
try {
    // Check if audit_logs table exists
    $tableCheck = $db->query("SHOW TABLES LIKE 'audit_logs'");
    if ($tableCheck->rowCount() === 0) {
        $auditLogs = [];
    } else {
        $sql = "
            SELECT 
                a.id,
                a.user_id,
                a.module,
                a.action,
                a.description,
                a.created_at,
                u.username as user_name
            FROM audit_logs a
            LEFT JOIN users u ON a.user_id = u.user_id
            WHERE 1=1
        ";
        
        $params = [];
        
        // Add date range filter if provided
        if (!empty($dateFrom)) {
            $sql .= " AND DATE(a.created_at) >= ?";
            $params[] = $dateFrom;
        }
        
        if (!empty($dateTo)) {
            $sql .= " AND DATE(a.created_at) <= ?";
            $params[] = $dateTo;
        }
        
        $sql .= " ORDER BY a.created_at DESC";
        
        $stmtLogs = $db->prepare($sql);
        $stmtLogs->execute($params);
        $auditLogs = $stmtLogs->fetchAll(PDO::FETCH_ASSOC);
    }
} catch (PDOException $e) {
    // Log error for debugging
    error_log("Error fetching audit logs: " . $e->getMessage());
    $auditLogs = [];
}


// Include header
include __DIR__ . '/../header/header.php';

// Include sidebar
include __DIR__ . '/../sidebar/sidebar.php';
?>

<!-- Flatpickr CSS -->
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/flatpickr/dist/flatpickr.min.css">
<!-- Flatpickr Dark Theme CSS -->
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/flatpickr/dist/themes/dark.css">

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <!-- Page Header -->
        <div class="mb-6">
            <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">Audit Log</h1>
            <p class="text-gray-600 dark:text-gray-400">View system activity and user actions</p>
        </div>
        
        <!-- Audit Log Section -->
        <div class="dashboard-glass-panel rounded-xl p-6">
            <!-- Header -->
            <div class="flex flex-col sm:flex-row items-start sm:items-center justify-between mb-6 gap-4">
                <div class="flex items-center gap-3">
                    <h2 class="text-xl font-semibold text-gray-900 dark:text-gray-100">Activity Log</h2>
                    <span class="px-3 py-1 text-sm font-medium text-zinc-200 bg-white/10 rounded-full border border-white/10">
                        <?php echo count($auditLogs); ?> entries
                    </span>
                </div>
                
                <!-- Filter Buttons -->
                <div class="flex items-center gap-2 flex-wrap">
                    <button 
                        onclick="filterLogs('all')"
                        class="filter-btn active px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-[#000080] dark:bg-blue-500 text-white">
                        All
                    </button>
                    <button 
                        onclick="filterLogs('users')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Users
                    </button>
                    <button 
                        onclick="filterLogs('storage')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Storage
                    </button>
                    <button 
                        onclick="filterLogs('auth')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Auth
                    </button>
                    <button 
                        onclick="filterLogs('company')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Company
                    </button>
                    <button 
                        onclick="filterLogs('product')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Product
                    </button>
                    <button 
                        onclick="filterLogs('transaction')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Transaction
                    </button>
                    <button 
                        onclick="filterLogs('discount')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Discount
                    </button>
                    <button 
                        onclick="filterLogs('inventory')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Inventory
                    </button>
                    <button 
                        onclick="filterLogs('category')"
                        class="filter-btn px-4 py-2 text-sm font-medium rounded-lg transition-colors bg-white/5 text-zinc-300 hover:bg-white/10 border border-white/10">
                        Category
                    </button>
                </div>
            </div>
            
            <!-- Search and Date Range Filters -->
            <div class="mb-4 space-y-4">
                <!-- Search Input -->
                <div class="relative">
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-500 dark:text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"></path>
                        </svg>
                    </div>
                    <input 
                        type="text" 
                        id="logSearch" 
                        placeholder="Search logs..." 
                        class="dashboard-search-input block w-full pl-10 pr-3 py-2 border border-white/10 rounded-xl leading-5 bg-white/5 text-zinc-100 placeholder-zinc-500 focus:outline-none focus:ring-2 focus:ring-purple-500/35 focus:border-purple-400/40 transition-colors"
                    >
                </div>
                
                <!-- Date Range Filter -->
                <div class="flex flex-col sm:flex-row gap-4">
                    <div class="w-full sm:w-48">
                        <label for="dateFrom" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">
                            From Date
                        </label>
                        <div class="flatpickr-input-wrapper relative">
                            <input 
                                type="text" 
                                id="dateFrom" 
                                placeholder="Select date"
                                value="<?php echo htmlspecialchars($dateFrom); ?>"
                                class="flatpickr-input block w-full px-3 py-2 pr-10 border border-white/10 rounded-xl leading-5 bg-white/5 text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-purple-500 transition-colors"
                                readonly
                            >
                        </div>
                    </div>
                    <div class="w-full sm:w-48">
                        <label for="dateTo" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">
                            To Date
                        </label>
                        <div class="flatpickr-input-wrapper relative">
                            <input 
                                type="text" 
                                id="dateTo" 
                                placeholder="Select date"
                                value="<?php echo htmlspecialchars($dateTo); ?>"
                                class="flatpickr-input block w-full px-3 py-2 pr-10 border border-white/10 rounded-xl leading-5 bg-white/5 text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-purple-500 transition-colors"
                                readonly
                            >
                        </div>
                    </div>
                    <div class="flex items-end">
                        <button 
                            type="button"
                            id="applyDateFilter"
                            onclick="applyDateFilter()"
                            class="px-4 py-2 bg-[#000080] dark:bg-blue-500 text-white font-medium rounded-lg hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2"
                        >
                            Apply Filter
                        </button>
                        <button 
                            type="button"
                            id="clearDateFilter"
                            onclick="clearDateFilter()"
                            class="ml-2 px-4 py-2 bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 font-medium rounded-lg hover:bg-gray-200 dark:hover:bg-gray-600 transition-colors focus:outline-none focus:ring-2 focus:ring-gray-500 focus:ring-offset-2"
                        >
                            Clear
                        </button>
                    </div>
                </div>
            </div>
            
            <!-- Audit Log Table -->
            <div class="overflow-x-auto dashboard-card-scroll rounded-xl border border-white/10">
                <table class="dashboard-table min-w-full divide-y divide-white/10" id="auditLogTable">
                    <thead class="bg-transparent">
                        <tr>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider cursor-pointer hover:bg-white/5 transition-colors" onclick="sortLogTable(0)">
                                <div class="flex items-center space-x-1">
                                    <span>No.</span>
                                    <div class="flex flex-col">
                                        <svg class="w-3 h-3 sort-arrow-up" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 15l7-7 7 7"></path>
                                        </svg>
                                        <svg class="w-3 h-3 sort-arrow-down" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"></path>
                                        </svg>
                                    </div>
                                </div>
                            </th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">User</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Module</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Action</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider">Description</th>
                            <th class="px-6 py-3 text-left text-xs font-medium text-zinc-400 uppercase tracking-wider cursor-pointer hover:bg-white/5 transition-colors" onclick="sortLogTable(5)">
                                <div class="flex items-center space-x-1">
                                    <span>Date & Time</span>
                                    <div class="flex flex-col">
                                        <svg class="w-3 h-3 sort-arrow-up" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 15l7-7 7 7"></path>
                                        </svg>
                                        <svg class="w-3 h-3 sort-arrow-down" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"></path>
                                        </svg>
                                    </div>
                                </div>
                            </th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-white/10" id="auditLogTableBody">
                        <?php if (empty($auditLogs)): ?>
                            <tr>
                                <td colspan="6" class="px-6 py-4 text-center text-gray-500 dark:text-gray-400">No audit logs found</td>
                            </tr>
                        <?php else: ?>
                            <?php foreach ($auditLogs as $index => $log): ?>
                                <tr class="hover:bg-white/5 log-row" 
                                    data-module="<?php echo strtolower(htmlspecialchars($log['module'] ?? '')); ?>"
                                    data-action="<?php echo strtolower(htmlspecialchars($log['action'] ?? '')); ?>"
                                    data-user="<?php echo strtolower(htmlspecialchars($log['user_name'] ?? '')); ?>"
                                    data-date="<?php echo date('Y-m-d', strtotime($log['created_at'])); ?>">
                                    <td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-zinc-100" data-sort-value="<?php echo $index + 1; ?>">
                                        <?php echo $index + 1; ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-zinc-100">
                                        <?php echo htmlspecialchars($log['user_name'] ?? 'System'); ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">
                                        <?php 
                                        $module = strtolower($log['module'] ?? 'n/a');
                                        $moduleColors = [
                                            'auth' => ['bg' => 'bg-purple-50 dark:bg-purple-900', 'text' => 'text-purple-700 dark:text-purple-200'],
                                            'login' => ['bg' => 'bg-purple-50 dark:bg-purple-900', 'text' => 'text-purple-700 dark:text-purple-200'],
                                            'logout' => ['bg' => 'bg-pink-50 dark:bg-pink-900', 'text' => 'text-pink-700 dark:text-pink-200'],
                                            'company' => ['bg' => 'bg-slate-50 dark:bg-slate-800', 'text' => 'text-slate-800 dark:text-slate-200'],
                                            'users' => ['bg' => 'bg-indigo-50 dark:bg-indigo-900', 'text' => 'text-indigo-700 dark:text-indigo-200'],
                                            'storage' => ['bg' => 'bg-cyan-50 dark:bg-cyan-900', 'text' => 'text-cyan-700 dark:text-cyan-200'],
                                            'product' => ['bg' => 'bg-blue-50 dark:bg-blue-900', 'text' => 'text-blue-700 dark:text-blue-200'],
                                            'transaction' => ['bg' => 'bg-green-50 dark:bg-green-900', 'text' => 'text-green-700 dark:text-green-200'],
                                            'discount' => ['bg' => 'bg-yellow-50 dark:bg-yellow-900', 'text' => 'text-yellow-700 dark:text-yellow-200'],
                                            'inventory' => ['bg' => 'bg-amber-50 dark:bg-amber-900/40', 'text' => 'text-amber-800 dark:text-amber-200'],
                                            'category' => ['bg' => 'bg-orange-50 dark:bg-orange-900/40', 'text' => 'text-orange-800 dark:text-orange-200'],
                                        ];
                                        $colors = $moduleColors[$module] ?? ['bg' => 'bg-gray-100 dark:bg-gray-800', 'text' => 'text-gray-800 dark:text-gray-200'];
                                        ?>
                                        <span class="inline-block px-3 py-1 text-xs font-medium rounded-full <?php echo $colors['bg']; ?> <?php echo $colors['text']; ?>">
                                            <?php echo ucfirst($module); ?>
                                        </span>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-zinc-100">
                                        <?php echo htmlspecialchars($log['action'] ?? 'N/A'); ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-zinc-300 max-w-md">
                                        <?php echo htmlspecialchars($log['description'] ?? 'No description'); ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-zinc-400" data-sort-value="<?php echo strtotime($log['created_at']); ?>">
                                        <?php echo date('M d, Y H:i:s', strtotime($log['created_at'])); ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
            
            <!-- Pagination -->
            <div class="flex items-center justify-between mt-6 px-2">
                <div class="text-sm text-gray-700 dark:text-gray-300">
                    Showing <span id="paginationInfo" class="font-medium">1-<?php echo min(10, count($auditLogs)); ?></span> of <span id="totalItems" class="font-medium"><?php echo count($auditLogs); ?></span> entries
                </div>
                <div class="flex items-center space-x-2">
                    <button 
                        id="prevPage" 
                        class="px-3 py-2 text-sm font-medium text-gray-500 bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-600 rounded-lg hover:bg-gray-50 dark:hover:bg-gray-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                        disabled
                    >
                        Previous
                    </button>
                    <div id="pageNumbers" class="flex items-center space-x-1">
                        <!-- Page numbers will be generated here -->
                    </div>
                    <button 
                        id="nextPage" 
                        class="px-3 py-2 text-sm font-medium text-gray-500 bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-600 rounded-lg hover:bg-gray-50 dark:hover:bg-gray-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                    >
                        Next
                    </button>
                </div>
            </div>
        </div>
    </div>
</main>

<script>
    // Pagination variables
    let currentPage = 1;
    const itemsPerPage = 10;
    let allRows = [];
    let filteredRows = [];
    let currentFilter = 'all';
    
    // Initialize pagination
    function initializePagination() {
        const tableBody = document.getElementById('auditLogTableBody');
        allRows = Array.from(tableBody.querySelectorAll('tr.log-row'));
        filteredRows = [...allRows];
        updatePagination();
    }
    
    // Update pagination display
    function updatePagination() {
        const tableBody = document.getElementById('auditLogTableBody');
        const totalItems = filteredRows.length;
        const totalPages = Math.ceil(totalItems / itemsPerPage);
        
        // Hide all rows first
        allRows.forEach(row => {
            row.style.display = 'none';
        });
        
        // Remove existing "no results" row
        const existingNoResults = tableBody.querySelector('tr:not(.log-row)');
        if (existingNoResults && existingNoResults.querySelector('td[colspan]')) {
            existingNoResults.remove();
        }
        
        // Show rows for current page
        if (totalItems === 0) {
            const noResultsRow = document.createElement('tr');
            noResultsRow.innerHTML = '<td colspan="6" class="px-6 py-4 text-center text-gray-500 dark:text-gray-400">No audit logs found.</td>';
            tableBody.appendChild(noResultsRow);
        } else {
            const startIndex = (currentPage - 1) * itemsPerPage;
            const endIndex = startIndex + itemsPerPage;
            const rowsToShow = filteredRows.slice(startIndex, endIndex);
            
            rowsToShow.forEach(row => {
                row.style.display = 'table-row';
            });
        }
        
        // Update pagination info
        const startItem = totalItems === 0 ? 0 : (currentPage - 1) * itemsPerPage + 1;
        const endItem = Math.min(currentPage * itemsPerPage, totalItems);
        document.getElementById('paginationInfo').textContent = `${startItem}-${endItem}`;
        document.getElementById('totalItems').textContent = totalItems;
        
        // Update pagination buttons
        const prevButton = document.getElementById('prevPage');
        const nextButton = document.getElementById('nextPage');
        prevButton.disabled = currentPage === 1;
        nextButton.disabled = currentPage >= totalPages || totalPages === 0;
        
        // Update page numbers
        updatePageNumbers(totalPages);
    }
    
    // Update page number buttons
    function updatePageNumbers(totalPages) {
        const pageNumbersContainer = document.getElementById('pageNumbers');
        pageNumbersContainer.innerHTML = '';
        
        if (totalPages === 0) return;
        
        let startPage = Math.max(1, currentPage - 2);
        let endPage = Math.min(totalPages, startPage + 4);
        
        if (endPage - startPage < 4) {
            startPage = Math.max(1, endPage - 4);
        }
        
        for (let i = startPage; i <= endPage; i++) {
            const pageButton = document.createElement('button');
            pageButton.className = `px-3 py-2 text-sm font-medium rounded-lg transition-colors ${
                i === currentPage
                    ? 'bg-[#000080] dark:bg-blue-500 text-white'
                    : 'text-gray-700 dark:text-gray-300 bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-600 hover:bg-gray-50 dark:hover:bg-gray-700'
            }`;
            pageButton.textContent = i;
            pageButton.onclick = () => goToPage(i);
            pageNumbersContainer.appendChild(pageButton);
        }
    }
    
    // Go to specific page
    function goToPage(page) {
        const totalPages = Math.ceil(filteredRows.length / itemsPerPage);
        if (page >= 1 && page <= totalPages) {
            currentPage = page;
            updatePagination();
        }
    }
    
    // Previous page
    document.getElementById('prevPage').addEventListener('click', () => {
        if (currentPage > 1) {
            currentPage--;
            updatePagination();
        }
    });
    
    // Next page
    document.getElementById('nextPage').addEventListener('click', () => {
        const totalPages = Math.ceil(filteredRows.length / itemsPerPage);
        if (currentPage < totalPages) {
            currentPage++;
            updatePagination();
        }
    });
    
    // Filter logs by module
    function filterLogs(module) {
        currentFilter = module;
        
        // Update filter button states
        document.querySelectorAll('.filter-btn').forEach(btn => {
            btn.classList.remove('active', 'bg-[#000080]', 'dark:bg-blue-500', 'text-white');
            btn.classList.add('bg-white/5', 'text-zinc-300', 'border', 'border-white/10');
        });
        
        // Find and activate the clicked button
        document.querySelectorAll('.filter-btn').forEach(btn => {
            const onclickAttr = btn.getAttribute('onclick');
            if (onclickAttr && onclickAttr.includes(`filterLogs('${module}')`)) {
                btn.classList.add('active', 'bg-[#000080]', 'dark:bg-blue-500', 'text-white');
                btn.classList.remove('bg-white/5', 'text-zinc-300', 'border', 'border-white/10');
            }
        });
        
        // Apply filters
        const searchTerm = document.getElementById('logSearch').value.toLowerCase();
        filterLogsBySearch(searchTerm, module);
    }
    
    // Filter logs by search, module, and date range
    function filterLogsBySearch(searchTerm, module = currentFilter) {
        const rows = Array.from(document.querySelectorAll('#auditLogTableBody .log-row'));
        const dateFrom = document.getElementById('dateFrom').value;
        const dateTo = document.getElementById('dateTo').value;
        
        filteredRows = rows.filter(row => {
            const rowModule = row.getAttribute('data-module') || '';
            const rowAction = row.getAttribute('data-action') || '';
            const rowUser = row.getAttribute('data-user') || '';
            const cells = row.querySelectorAll('td');
            
            // Module filter
            let matchesModule = module === 'all' || rowModule === module;
            
            // Search filter
            let matchesSearch = !searchTerm;
            if (searchTerm) {
                for (let i = 0; i < cells.length; i++) {
                    const cellText = cells[i].textContent.toLowerCase();
                    if (cellText.includes(searchTerm) || 
                        rowModule.includes(searchTerm) || 
                        rowAction.includes(searchTerm) || 
                        rowUser.includes(searchTerm)) {
                        matchesSearch = true;
                        break;
                    }
                }
            }
            
            // Date range filter
            let matchesDate = true;
            if (dateFrom || dateTo) {
                // Get date from data attribute (more reliable)
                const rowDateStr = row.getAttribute('data-date');
                if (rowDateStr) {
                    const rowDate = new Date(rowDateStr);
                    
                    if (dateFrom) {
                        const fromDate = new Date(dateFrom);
                        fromDate.setHours(0, 0, 0, 0);
                        if (rowDate < fromDate) {
                            matchesDate = false;
                        }
                    }
                    
                    if (dateTo && matchesDate) {
                        const toDate = new Date(dateTo);
                        toDate.setHours(23, 59, 59, 999);
                        if (rowDate > toDate) {
                            matchesDate = false;
                        }
                    }
                } else {
                    matchesDate = false;
                }
            }
            
            return matchesModule && matchesSearch && matchesDate;
        });
        
        // Reset to first page when filtering
        currentPage = 1;
        updatePagination();
    }
    
    // Apply date filter (update table without page refresh)
    function applyDateFilter() {
        const dateFrom = document.getElementById('dateFrom').value;
        const dateTo = document.getElementById('dateTo').value;
        
        // Update URL without reloading (for bookmarking/sharing)
        const url = new URL(window.location.href);
        
        if (dateFrom) {
            url.searchParams.set('date_from', dateFrom);
        } else {
            url.searchParams.delete('date_from');
        }
        
        if (dateTo) {
            url.searchParams.set('date_to', dateTo);
        } else {
            url.searchParams.delete('date_to');
        }
        
        // Update URL without reloading page
        window.history.pushState({}, '', url.toString());
        
        // Apply filter to table
        const searchTerm = document.getElementById('logSearch').value.toLowerCase();
        filterLogsBySearch(searchTerm, currentFilter);
    }
    
    // Clear date filter (update table without page refresh)
    function clearDateFilter() {
        // Clear Flatpickr instances
        const dateFromPicker = document.getElementById('dateFrom')?._flatpickr;
        const dateToPicker = document.getElementById('dateTo')?._flatpickr;
        
        if (dateFromPicker) {
            dateFromPicker.clear();
        }
        if (dateToPicker) {
            dateToPicker.clear();
        }
        
        // Update URL without reloading
        const url = new URL(window.location.href);
        url.searchParams.delete('date_from');
        url.searchParams.delete('date_to');
        window.history.pushState({}, '', url.toString());
        
        // Apply filter to table (with cleared dates)
        const searchTerm = document.getElementById('logSearch').value.toLowerCase();
        filterLogsBySearch(searchTerm, currentFilter);
    }
    
    // Table search functionality
    const logSearch = document.getElementById('logSearch');
    if (logSearch) {
        logSearch.addEventListener('input', function(e) {
            filterLogsBySearch(e.target.value.toLowerCase(), currentFilter);
        });
    }
    
    // Note: Date filtering is now handled automatically by Flatpickr onChange events
    // No need for separate change event listeners
    
    // Table sorting
    let sortDirection = {};
    
    function sortLogTable(columnIndex) {
        const tbody = document.getElementById('auditLogTableBody');
        const rows = Array.from(tbody.querySelectorAll('tr.log-row'));
        
        if (rows.length === 0) return;
        
        // Toggle sort direction
        if (!sortDirection[columnIndex]) {
            sortDirection[columnIndex] = 'asc';
        } else if (sortDirection[columnIndex] === 'asc') {
            sortDirection[columnIndex] = 'desc';
        } else {
            sortDirection[columnIndex] = 'asc';
        }
        
        const direction = sortDirection[columnIndex];
        
        // Sort rows
        rows.sort((a, b) => {
            const aCell = a.querySelectorAll('td')[columnIndex];
            const bCell = b.querySelectorAll('td')[columnIndex];
            
            if (!aCell || !bCell) return 0;
            
            let aValue = aCell.getAttribute('data-sort-value') || aCell.textContent.trim();
            let bValue = bCell.getAttribute('data-sort-value') || bCell.textContent.trim();
            
            const aNum = parseFloat(aValue);
            const bNum = parseFloat(bValue);
            
            if (!isNaN(aNum) && !isNaN(bNum)) {
                return direction === 'asc' ? aNum - bNum : bNum - aNum;
            }
            
            if (direction === 'asc') {
                return aValue.localeCompare(bValue);
            } else {
                return bValue.localeCompare(aValue);
            }
        });
        
        // Clear tbody and append sorted rows
        tbody.innerHTML = '';
        rows.forEach(row => tbody.appendChild(row));
        
        // Reinitialize
        initializePagination();
    }
    
    // Initialize on page load
    document.addEventListener('DOMContentLoaded', function() {
        initializePagination();
        initializeDatePickers();
    });
    
    // Initialize Flatpickr date pickers
    function initializeDatePickers() {
        // Check if dark mode is active
        const isDarkMode = document.body.classList.contains('dark-mode');
        
        // Configure Flatpickr options
        const flatpickrOptions = {
            dateFormat: 'Y-m-d',
            allowInput: false,
            clickOpens: true,
            theme: isDarkMode ? 'dark' : 'default',
            appendTo: document.body,
            static: false,
            monthSelectorType: 'static',
            locale: {
                firstDayOfWeek: 1
            }
        };
        
        // Initialize From Date picker
        const dateFromInput = document.getElementById('dateFrom');
        if (dateFromInput) {
            flatpickr(dateFromInput, {
                ...flatpickrOptions,
                maxDate: document.getElementById('dateTo')?.value || null,
                onChange: function(selectedDates, dateStr) {
                    // Update max date of "To Date" picker
                    const dateToPicker = document.getElementById('dateTo')?._flatpickr;
                    if (dateToPicker) {
                        dateToPicker.set('minDate', dateStr || null);
                    }
                    // Update URL without reloading
                    const url = new URL(window.location.href);
                    if (dateStr) {
                        url.searchParams.set('date_from', dateStr);
                    } else {
                        url.searchParams.delete('date_from');
                    }
                    window.history.pushState({}, '', url.toString());
                    // Trigger filter update automatically
                    filterLogsBySearch(logSearch ? logSearch.value.toLowerCase() : '', currentFilter);
                }
            });
        }
        
        // Initialize To Date picker
        const dateToInput = document.getElementById('dateTo');
        if (dateToInput) {
            flatpickr(dateToInput, {
                ...flatpickrOptions,
                minDate: document.getElementById('dateFrom')?.value || null,
                onChange: function(selectedDates, dateStr) {
                    // Update min date of "From Date" picker
                    const dateFromPicker = document.getElementById('dateFrom')?._flatpickr;
                    if (dateFromPicker) {
                        dateFromPicker.set('maxDate', dateStr || null);
                    }
                    // Update URL without reloading
                    const url = new URL(window.location.href);
                    if (dateStr) {
                        url.searchParams.set('date_to', dateStr);
                    } else {
                        url.searchParams.delete('date_to');
                    }
                    window.history.pushState({}, '', url.toString());
                    // Trigger filter update automatically
                    filterLogsBySearch(logSearch ? logSearch.value.toLowerCase() : '', currentFilter);
                }
            });
        }
    }
</script>

<!-- Flatpickr JS -->
<script src="https://cdn.jsdelivr.net/npm/flatpickr"></script>

<style>
    html, body, #mainContent {
        scrollbar-width: thin;
        scrollbar-color: rgba(161, 161, 170, 0.72) rgba(255, 255, 255, 0.08);
    }
    html::-webkit-scrollbar,
    body::-webkit-scrollbar,
    #mainContent::-webkit-scrollbar {
        width: 10px;
        height: 10px;
    }
    html::-webkit-scrollbar-track,
    body::-webkit-scrollbar-track,
    #mainContent::-webkit-scrollbar-track {
        background: rgba(255, 255, 255, 0.06);
        border-radius: 999px;
    }
    html::-webkit-scrollbar-thumb,
    body::-webkit-scrollbar-thumb,
    #mainContent::-webkit-scrollbar-thumb {
        background: linear-gradient(180deg, rgba(113, 113, 122, 0.9), rgba(82, 82, 91, 0.9));
        border-radius: 999px;
        border: 2px solid rgba(15, 23, 42, 0.35);
    }
    html::-webkit-scrollbar-thumb:hover,
    body::-webkit-scrollbar-thumb:hover,
    #mainContent::-webkit-scrollbar-thumb:hover {
        background: linear-gradient(180deg, rgba(161, 161, 170, 0.96), rgba(113, 113, 122, 0.96));
    }

    #mainContent .dashboard-glass-panel {
        background: linear-gradient(165deg, rgba(255, 255, 255, 0.03) 0%, rgba(12, 10, 24, 0.18) 55%, rgba(6, 4, 14, 0.28) 100%);
        backdrop-filter: blur(16px) saturate(1.15);
        -webkit-backdrop-filter: blur(16px) saturate(1.15);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow: 0 16px 48px rgba(0, 0, 0, 0.25), inset 0 1px 0 rgba(255, 255, 255, 0.03);
    }
    #mainContent .dashboard-glass-panel table.dashboard-table thead tr:first-child th,
    #mainContent .dashboard-glass-panel table.min-w-full thead tr:first-child th {
        background-color: rgba(63, 63, 70, 0.5) !important;
        color: rgba(244, 244, 245, 0.98) !important;
        border-color: rgba(255, 255, 255, 0.1) !important;
    }
    #mainContent .dashboard-glass-panel table.dashboard-table tbody tr,
    #mainContent .dashboard-glass-panel table.min-w-full tbody tr {
        background-color: rgba(255, 255, 255, 0.02);
    }
    #mainContent .dashboard-glass-panel table.dashboard-table tbody tr:hover,
    #mainContent .dashboard-glass-panel table.min-w-full tbody tr:hover {
        background-color: rgba(255, 255, 255, 0.06) !important;
    }
    #mainContent .dashboard-card-scroll {
        overflow: auto;
        scrollbar-width: thin;
        scrollbar-color: rgba(161, 161, 170, 0.72) rgba(255, 255, 255, 0.08);
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar {
        width: 9px;
        height: 9px;
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar-track {
        background: rgba(255, 255, 255, 0.07);
        border-radius: 999px;
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar-thumb {
        background: linear-gradient(180deg, rgba(113, 113, 122, 0.9), rgba(82, 82, 91, 0.9));
        border-radius: 999px;
        border: 2px solid rgba(17, 24, 39, 0.25);
    }
    #mainContent .dashboard-card-scroll::-webkit-scrollbar-thumb:hover {
        background: linear-gradient(180deg, rgba(161, 161, 170, 0.96), rgba(113, 113, 122, 0.96));
    }

    /* Sort arrows styling */
    .sort-arrow-up,
    .sort-arrow-down {
        color: #9ca3af;
        opacity: 0.5;
        transition: all 0.2s;
    }
    
    th:hover .sort-arrow-up,
    th:hover .sort-arrow-down {
        opacity: 0.8;
    }
    
    /* Flatpickr custom styling */
    .flatpickr-calendar {
        border-radius: 0.5rem;
        box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1), 0 4px 6px -2px rgba(0, 0, 0, 0.05);
    }
    
    .flatpickr-calendar.dark {
        background: #1f2937;
        border-color: #374151;
    }
    
    .flatpickr-calendar.dark .flatpickr-months {
        background: #1f2937;
        color: #f9fafb;
    }
    
    .flatpickr-calendar.dark .flatpickr-weekdays {
        background: #1f2937;
    }
    
    .flatpickr-calendar.dark .flatpickr-day {
        color: #f9fafb;
    }
    
    .flatpickr-calendar.dark .flatpickr-day:hover {
        background: #374151;
    }
    
    .flatpickr-calendar.dark .flatpickr-day.selected,
    .flatpickr-calendar.dark .flatpickr-day.startRange,
    .flatpickr-calendar.dark .flatpickr-day.endRange {
        background: #2563eb;
        border-color: #2563eb;
    }
    
    /* White calendar icon */
    .flatpickr-input[readonly] {
        cursor: pointer;
    }
    
    /* Custom calendar icon - White for dark mode, dark for light mode */
    .flatpickr-input-wrapper {
        position: relative;
    }
    
    .flatpickr-input-wrapper::after {
        content: '';
        position: absolute;
        right: 12px;
        top: 50%;
        transform: translateY(-50%);
        width: 20px;
        height: 20px;
        background-size: contain;
        background-repeat: no-repeat;
        background-position: center;
        pointer-events: none;
        opacity: 0.8;
        z-index: 1;
    }
    
    /* White icon for dark mode */
    body.dark-mode .flatpickr-input-wrapper::after {
        background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24' stroke='white'%3E%3Cpath stroke-linecap='round' stroke-linejoin='round' stroke-width='2' d='M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z'/%3E%3C/svg%3E");
    }
    
    /* Dark icon for light mode */
    body:not(.dark-mode) .flatpickr-input-wrapper::after {
        background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24' stroke='%23374151'%3E%3Cpath stroke-linecap='round' stroke-linejoin='round' stroke-width='2' d='M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z'/%3E%3C/svg%3E");
    }
    
    /* Hide default Flatpickr calendar icon if any */
    .flatpickr-input[readonly] {
        cursor: pointer;
    }
    
    /* Dark mode styles */
    body.dark-mode .bg-white {
        background-color: #1f2937 !important;
    }
    body.dark-mode .text-gray-900 {
        color: #f9fafb !important;
    }
    body.dark-mode .text-gray-600 {
        color: #d1d5db !important;
    }
    body.dark-mode .text-gray-500 {
        color: #9ca3af !important;
    }
    body.dark-mode .border-gray-200 {
        border-color: #374151 !important;
    }
    body.dark-mode .bg-gray-50 {
        background-color: #374151 !important;
    }
    body.dark-mode .hover\:bg-gray-50:hover {
        background-color: #4b5563 !important;
    }
    body.dark-mode .divide-gray-200 > * {
        border-color: #374151 !important;
    }
</style>

<?php
// Include footer
include __DIR__ . '/../footer/footer.php';
?>
