<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../php/includes/functions.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    header('Location: ' . APP_INDEX . '?page=login');
    exit;
}

if (!isCurrentUserAdmin()) {
    header('Location: ' . APP_INDEX . '?page=home');
    exit;
}

$db = Database::getInstance()->getConnection();
$settings = [
    'company_name' => '',
    'system_name' => '',
    'company_email' => '',
    'company_app_pass' => '',
    'company_favicon' => '',
];

try {
    $stmt = $db->query('SELECT company_name, system_name, company_email, company_app_pass, company_favicon FROM company WHERE id = 1 LIMIT 1');
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (is_array($row)) {
        $settings = array_merge($settings, $row);
    }
} catch (Throwable $e) {
    // Keep defaults.
}

$faviconPreviewUrl = '';
$faviconValue = trim((string) ($settings['company_favicon'] ?? ''));
if ($faviconValue !== '') {
    if (preg_match('/^https?:\/\//i', $faviconValue)) {
        $faviconPreviewUrl = $faviconValue;
    } elseif (strpos($faviconValue, 'assets/') === 0) {
        $faviconPreviewUrl = rtrim(APP_URL, '/') . '/' . ltrim($faviconValue, '/');
    } else {
        $faviconPreviewUrl = rtrim(APP_URL, '/') . '/assets/uploads/storage/favicon/' . rawurlencode(basename($faviconValue));
    }
}

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <div class="mb-6">
            <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">Settings</h1>
            <p class="text-gray-600 dark:text-gray-400">Manage basic system and company settings</p>
        </div>

        <div class="mb-6">
            <div class="profile-glass-card rounded-xl p-2 inline-flex gap-2">
                <button
                    type="button"
                    class="settings-tab-btn is-active px-4 py-2 rounded-lg text-sm font-medium text-white bg-[#000080] dark:bg-blue-500"
                    data-tab-target="tab-company"
                    aria-selected="true"
                >
                    Company Settings
                </button>
                <button
                    type="button"
                    class="settings-tab-btn px-4 py-2 rounded-lg text-sm font-medium text-gray-700 dark:text-gray-200"
                    data-tab-target="tab-page-checker"
                    aria-selected="false"
                >
                    Page Checker
                </button>
            </div>
        </div>

        <section id="tab-company" class="settings-tab-panel is-active">
            <form id="settingsForm" class="grid grid-cols-1 xl:grid-cols-3 gap-6" enctype="multipart/form-data">
                <section class="profile-glass-card rounded-xl p-6 xl:col-span-2">
                    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-4">Company Settings</h2>
                    <div class="space-y-4">
                        <div>
                            <label for="company_name" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Company Name</label>
                            <input type="text" id="company_name" name="company_name" required value="<?php echo htmlspecialchars((string) ($settings['company_name'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>" class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500">
                        </div>
                        <div>
                            <label for="system_name" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">System Name</label>
                            <input type="text" id="system_name" name="system_name" value="<?php echo htmlspecialchars((string) ($settings['system_name'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>" class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500">
                        </div>
                        <div>
                            <label for="company_email" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Company Email</label>
                            <input type="email" id="company_email" name="company_email" value="<?php echo htmlspecialchars((string) ($settings['company_email'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>" class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500">
                        </div>
                        <div>
                            <label for="company_app_pass" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Company App Password</label>
                            <input type="password" id="company_app_pass" name="company_app_pass" value="<?php echo htmlspecialchars((string) ($settings['company_app_pass'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>" class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500" autocomplete="new-password">
                            <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">For Gmail: use an <a href="https://myaccount.google.com/apppasswords" class="text-blue-600 dark:text-blue-400 hover:underline" target="_blank" rel="noopener">App Password</a> (16 characters), not your normal Gmail password.</p>
                        </div>
                    </div>
                </section>

                <section class="profile-glass-card rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-4">Favicon</h2>
                    <div class="space-y-4">
                        <div class="rounded-xl border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 p-4">
                            <div class="w-20 h-20 rounded-xl bg-white/70 dark:bg-gray-700/60 border border-gray-200 dark:border-gray-600 mx-auto flex items-center justify-center overflow-hidden">
                                <img id="faviconPreview" src="<?php echo htmlspecialchars($faviconPreviewUrl, ENT_QUOTES, 'UTF-8'); ?>" alt="Favicon preview" class="w-full h-full object-contain <?php echo $faviconPreviewUrl === '' ? 'hidden' : ''; ?>">
                                <span id="faviconPlaceholder" class="text-xs text-gray-500 dark:text-gray-400 <?php echo $faviconPreviewUrl !== '' ? 'hidden' : ''; ?>">No favicon</span>
                            </div>
                        </div>
                        <div>
                            <label for="company_favicon" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Upload Favicon</label>
                            <input type="file" id="company_favicon" name="company_favicon" accept=".ico,image/x-icon,image/vnd.microsoft.icon,image/png,image/svg+xml,image/jpeg,image/webp" class="block w-full text-sm text-gray-700 dark:text-gray-300 file:mr-3 file:px-4 file:py-2 file:rounded-lg file:border-0 file:text-sm file:font-medium file:bg-[#000080] file:text-white hover:file:bg-[#0000a0] dark:file:bg-blue-500 dark:hover:file:bg-blue-600">
                            <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">Accepted: ICO, PNG, SVG, JPG, WEBP. Max 2MB.</p>
                        </div>
                    </div>
                </section>

                <div class="xl:col-span-3 flex justify-end">
                    <button type="submit" id="saveSettingsBtn" class="px-6 py-2.5 bg-[#000080] dark:bg-blue-500 text-white text-sm font-medium rounded-lg hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors">
                        Save Settings
                    </button>
                </div>
            </form>
        </section>

        <section id="tab-page-checker" class="settings-tab-panel hidden">
            <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
                <section class="profile-glass-card rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-3">Check Error Pages</h2>
                    <p class="text-sm text-gray-600 dark:text-gray-400 mb-4">Open built-in system pages for testing error and maintenance display.</p>
                    <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
                        <a href="<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=error&code=404" target="_blank" rel="noopener" class="px-3 py-2 rounded-lg text-center text-sm font-medium bg-[#000080] text-white hover:bg-[#0000a0] dark:bg-blue-500 dark:hover:bg-blue-600">404</a>
                        <a href="<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=error&code=401" target="_blank" rel="noopener" class="px-3 py-2 rounded-lg text-center text-sm font-medium bg-gray-700 text-white hover:bg-gray-600">401</a>
                        <a href="<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=error&code=500" target="_blank" rel="noopener" class="px-3 py-2 rounded-lg text-center text-sm font-medium bg-gray-700 text-white hover:bg-gray-600">500</a>
                        <a href="<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=error&code=503" target="_blank" rel="noopener" class="px-3 py-2 rounded-lg text-center text-sm font-medium bg-amber-600 text-white hover:bg-amber-500">Maintenance</a>
                    </div>
                    <p class="mt-4 text-xs text-gray-500 dark:text-gray-400">Tip: 503 is used as maintenance page preview.</p>
                </section>

                <section class="profile-glass-card rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-3">Page Status Checker</h2>
                    <p class="text-sm text-gray-600 dark:text-gray-400 mb-4">Check HTTP status for any app path (for example: <code>?page=missing-page</code>).</p>
                    <div class="space-y-3">
                        <div>
                            <label for="pageCheckPath" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">URL path or query</label>
                            <input type="text" id="pageCheckPath" placeholder="?page=missing-page" class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500">
                        </div>
                        <button type="button" id="checkPageBtn" class="px-4 py-2.5 bg-[#000080] dark:bg-blue-500 text-white text-sm font-medium rounded-lg hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors">Check Page</button>
                        <div id="pageCheckResult" class="hidden rounded-lg border border-white/15 bg-white/5 px-4 py-3 text-sm text-gray-200"></div>
                    </div>
                </section>

                <section class="profile-glass-card rounded-xl p-6 xl:col-span-2">
                    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-3">No Network Page</h2>
                    <p class="text-sm text-gray-600 dark:text-gray-400 mb-4">Open dedicated no-network page preview. This page auto reloads when internet is back online.</p>
                    <div class="flex flex-wrap items-center gap-3">
                        <a
                            href="<?php echo htmlspecialchars(APP_INDEX, ENT_QUOTES, 'UTF-8'); ?>?page=no-network"
                            target="_blank"
                            rel="noopener"
                            class="px-4 py-2.5 rounded-lg text-center text-sm font-medium bg-[#000080] text-white hover:bg-[#0000a0] dark:bg-blue-500 dark:hover:bg-blue-600 transition-colors"
                        >
                            Open No Network Page
                        </a>
                        <span class="text-xs text-gray-500 dark:text-gray-400">URL: <code>?page=no-network</code></span>
                    </div>
                </section>
            </div>
        </section>
    </div>
</main>

<script>
    function showToast(message, type = "info") {
        let container = document.getElementById("toastContainer");
        if (!container) {
            container = document.createElement("div");
            container.id = "toastContainer";
            container.className = "fixed top-4 right-4 z-[9999] space-y-2";
            document.body.appendChild(container);
        }

        const toast = document.createElement("div");
        const bgColor = type === "success" ? "bg-green-500 dark:bg-green-600" : type === "error" ? "bg-red-500 dark:bg-red-600" : "bg-blue-500 dark:bg-blue-600";
        toast.className = `${bgColor} text-white px-6 py-3 rounded-lg shadow-lg flex items-center gap-2 min-w-[280px]`;
        toast.innerHTML = `<span class="flex-1">${message}</span><button type="button" class="font-semibold">x</button>`;
        toast.querySelector("button").addEventListener("click", () => toast.remove());
        container.appendChild(toast);
        setTimeout(() => toast.remove(), 5000);
    }

    const faviconInput = document.getElementById("company_favicon");
    const faviconPreview = document.getElementById("faviconPreview");
    const faviconPlaceholder = document.getElementById("faviconPlaceholder");
    const tabs = Array.from(document.querySelectorAll(".settings-tab-btn"));
    const panels = Array.from(document.querySelectorAll(".settings-tab-panel"));
    const tabStorageKey = "settings.activeTab";

    function activateTab(tabId) {
        panels.forEach((panel) => {
            const isActive = panel.id === tabId;
            panel.classList.toggle("hidden", !isActive);
            panel.classList.toggle("is-active", isActive);
        });

        tabs.forEach((tab) => {
            const isActive = tab.dataset.tabTarget === tabId;
            tab.classList.toggle("is-active", isActive);
            tab.setAttribute("aria-selected", isActive ? "true" : "false");
            tab.classList.toggle("bg-[#000080]", isActive);
            tab.classList.toggle("dark:bg-blue-500", isActive);
            tab.classList.toggle("text-white", isActive);
            tab.classList.toggle("text-gray-700", !isActive);
            tab.classList.toggle("dark:text-gray-200", !isActive);
        });
    }

    tabs.forEach((tab) => {
        tab.addEventListener("click", () => {
            const target = tab.dataset.tabTarget || "tab-company";
            activateTab(target);
            try {
                localStorage.setItem(tabStorageKey, target);
            } catch (err) {
                // Ignore storage failures.
            }
        });
    });

    try {
        const savedTab = localStorage.getItem(tabStorageKey);
        if (savedTab && panels.some((panel) => panel.id === savedTab)) {
            activateTab(savedTab);
        } else {
            activateTab("tab-company");
        }
    } catch (err) {
        activateTab("tab-company");
    }

    faviconInput?.addEventListener("change", () => {
        const file = faviconInput.files && faviconInput.files[0] ? faviconInput.files[0] : null;
        if (!file) {
            return;
        }
        const allowed = [
            "image/x-icon",
            "image/vnd.microsoft.icon",
            "image/png",
            "image/svg+xml",
            "image/jpeg",
            "image/webp"
        ];
        if (!allowed.includes(file.type) && !/\.ico$/i.test(file.name)) {
            showToast("Invalid favicon format. Use ICO, PNG, SVG, JPG, or WEBP.", "error");
            faviconInput.value = "";
            return;
        }
        if (file.size > 2 * 1024 * 1024) {
            showToast("Favicon must be smaller than 2MB.", "error");
            faviconInput.value = "";
            return;
        }
        const tempUrl = URL.createObjectURL(file);
        if (faviconPreview) {
            faviconPreview.src = tempUrl;
            faviconPreview.classList.remove("hidden");
        }
        faviconPlaceholder?.classList.add("hidden");
    });

    document.getElementById("settingsForm").addEventListener("submit", async (event) => {
        event.preventDefault();
        const submitBtn = document.getElementById("saveSettingsBtn");
        const originalText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = "Saving...";

        try {
            const response = await fetch('<?php echo APP_URL; ?>/network/api/settings/update.php', {
                method: "POST",
                body: new FormData(event.target),
            });
            const contentType = response.headers.get("content-type") || "";
            if (!contentType.includes("application/json")) {
                throw new Error("Invalid server response");
            }
            const data = await response.json();
            showToast(data.message || "Settings update finished", data.status === "success" ? "success" : "error");
            if (data.status === "success" && typeof data.company_favicon_url === "string" && data.company_favicon_url !== "") {
                if (faviconPreview) {
                    faviconPreview.src = data.company_favicon_url + (data.company_favicon_url.includes("?") ? "&" : "?") + "t=" + Date.now();
                    faviconPreview.classList.remove("hidden");
                }
                faviconPlaceholder?.classList.add("hidden");
                const faviconEl = document.querySelector('link[rel="icon"]');
                if (faviconEl) {
                    faviconEl.setAttribute("href", data.company_favicon_url + (data.company_favicon_url.includes("?") ? "&" : "?") + "t=" + Date.now());
                }
            }
        } catch (error) {
            showToast("Unable to update settings", "error");
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = originalText;
        }
    });

    const pageCheckBtn = document.getElementById("checkPageBtn");
    const pageCheckPathInput = document.getElementById("pageCheckPath");
    const pageCheckResult = document.getElementById("pageCheckResult");

    function buildCheckUrl(rawInput) {
        const raw = (rawInput || "").trim();
        if (raw === "") {
            return '<?php echo APP_INDEX; ?>?page=home';
        }
        if (/^https?:\/\//i.test(raw)) {
            return raw;
        }
        if (raw.startsWith("?")) {
            return '<?php echo APP_INDEX; ?>' + raw;
        }
        if (raw.startsWith("/")) {
            return '<?php echo rtrim(APP_URL, "/"); ?>' + raw;
        }
        return '<?php echo APP_INDEX; ?>?page=' + encodeURIComponent(raw);
    }

    pageCheckBtn?.addEventListener("click", async () => {
        const url = buildCheckUrl(pageCheckPathInput?.value || "");
        if (!pageCheckResult) {
            return;
        }
        pageCheckBtn.disabled = true;
        const originalText = pageCheckBtn.textContent;
        pageCheckBtn.textContent = "Checking...";
        pageCheckResult.classList.remove("hidden");
        pageCheckResult.className = "rounded-lg border border-white/15 bg-white/5 px-4 py-3 text-sm text-gray-200";
        pageCheckResult.textContent = "Checking page status...";

        try {
            const response = await fetch(url, {
                method: "GET",
                credentials: "same-origin",
                redirect: "follow",
                cache: "no-store",
            });
            const status = response.status;
            const ok = status >= 200 && status < 300;
            pageCheckResult.classList.toggle("border-emerald-400/50", ok);
            pageCheckResult.classList.toggle("bg-emerald-500/10", ok);
            pageCheckResult.classList.toggle("border-amber-400/50", !ok);
            pageCheckResult.classList.toggle("bg-amber-500/10", !ok);
            pageCheckResult.innerHTML = "URL: <strong>" + url + "</strong><br>Status: <strong>" + status + " " + (response.statusText || "") + "</strong>";
        } catch (error) {
            pageCheckResult.classList.add("border-red-400/50", "bg-red-500/10");
            pageCheckResult.textContent = "Could not check this URL. Please verify the path.";
        } finally {
            pageCheckBtn.disabled = false;
            pageCheckBtn.textContent = originalText;
        }
    });
</script>

<style>
    #mainContent .settings-tab-panel {
        display: none;
    }
    #mainContent .settings-tab-panel.is-active {
        display: block;
    }
    #mainContent .settings-tab-btn {
        transition: all 0.2s ease;
    }
    #mainContent .settings-tab-btn:not(.is-active):hover {
        background: rgba(255, 255, 255, 0.08);
    }
    #mainContent .profile-glass-card {
        background: linear-gradient(
            165deg,
            rgba(255, 255, 255, 0.035) 0%,
            rgba(255, 255, 255, 0.005) 100%
        );
        backdrop-filter: blur(14px) saturate(1.2);
        -webkit-backdrop-filter: blur(14px) saturate(1.2);
        border: 1px solid rgba(255, 255, 255, 0.06);
        box-shadow:
            0 12px 40px rgba(0, 0, 0, 0.2),
            inset 0 1px 0 rgba(255, 255, 255, 0.03);
    }
    #mainContent .profile-glass-card input,
    #mainContent .profile-glass-card .border-gray-200,
    #mainContent .profile-glass-card .border-gray-300 {
        border-color: rgba(255, 255, 255, 0.14) !important;
    }
    #mainContent .profile-glass-card .bg-gray-50 {
        background-color: rgba(255, 255, 255, 0.03) !important;
    }
    body.dark-mode #mainContent .profile-glass-card .bg-gray-50,
    body.dark-mode #mainContent .profile-glass-card .dark\:bg-gray-700,
    body.dark-mode #mainContent .profile-glass-card .dark\:bg-gray-800 {
        background-color: rgba(255, 255, 255, 0.03) !important;
    }
</style>

<?php include __DIR__ . '/../footer/footer.php'; ?>

