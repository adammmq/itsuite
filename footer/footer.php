<?php
/**
 * Footer — closes layout (matches FAA pattern).
 */
?>
    <footer class="mt-5 border-t border-purple-900/35" id="mainFooter" style="background: linear-gradient(180deg, #030304 0%, #0a0a0f 100%);">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-3">
            <div class="flex justify-center items-center">
                <p class="text-sm text-zinc-500 text-center">
                    &copy; <?php echo date('Y'); ?> <?php echo htmlspecialchars(defined('APP_NAME') ? APP_NAME : 'IT Suite', ENT_QUOTES, 'UTF-8'); ?>. All rights reserved.
                </p>
            </div>
        </div>
    </footer>

    <style>
        body.dark-mode #mainFooter {
            background: linear-gradient(180deg, #030304 0%, #0a0a0f 100%) !important;
            border-top-color: rgba(88, 28, 135, 0.35) !important;
        }
        body.dark-mode #mainFooter .text-gray-600 {
            color: #a1a1aa !important;
        }
    </style>

    <script src="<?php echo APP_URL; ?>/js/utils/helpers.js"></script>
    <script src="<?php echo APP_URL; ?>/js/api/api.js"></script>
    <script src="<?php echo APP_URL; ?>/js/components/main.js"></script>
</body>
</html>
