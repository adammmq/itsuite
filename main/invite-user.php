<?php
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

$pageTitle = 'Invite user';

include __DIR__ . '/../header/header.php';
include __DIR__ . '/../sidebar/sidebar.php';
?>

<main class="main-content transition-all duration-300 flex-1" id="mainContent">
    <div class="px-6 pb-6 pt-0">
        <div class="mb-6">
            <nav class="text-sm text-zinc-500 mb-2" aria-label="Breadcrumb">
                <ol class="flex flex-wrap items-center gap-1.5">
                    <li><a href="<?php echo htmlspecialchars(APP_INDEX . '?page=home', ENT_QUOTES, 'UTF-8'); ?>" class="hover:text-purple-300 transition-colors">Home</a></li>
                    <li class="text-zinc-600" aria-hidden="true">/</li>
                    <li class="text-zinc-300 font-medium">Invite user</li>
                </ol>
            </nav>
            <h1 class="text-3xl font-bold text-gray-900 dark:text-gray-100 mb-2">Invite user</h1>
            <p class="text-gray-600 dark:text-gray-400">Enter the new user&rsquo;s email. They will receive a temporary password and can sign in, then change their password under Profile.</p>
        </div>

        <section class="max-w-lg bg-white dark:bg-gray-800 rounded-lg shadow-sm border border-gray-200 dark:border-gray-700 p-6">
            <form id="inviteUserForm" class="space-y-4">
                <div>
                    <label for="invite_email" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Email address</label>
                    <input type="email" id="invite_email" name="email" required autocomplete="off"
                        class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
                        placeholder="user@company.com">
                </div>
                <div>
                    <label for="invite_role_id" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Role</label>
                    <select id="invite_role_id" name="role_id"
                        class="block w-full px-4 py-2.5 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500 focus:border-blue-500">
                        <option value="2" selected>Staff</option>
                        <option value="1">Administrator</option>
                    </select>
                </div>
                <div class="flex justify-end pt-2">
                    <button type="submit" id="inviteSubmitBtn" class="px-6 py-2.5 bg-[#000080] dark:bg-blue-500 text-white text-sm font-medium rounded-lg hover:bg-[#0000a0] dark:hover:bg-blue-600 transition-colors disabled:opacity-50">
                        Send invitation
                    </button>
                </div>
            </form>
        </section>
    </div>
</main>

<script>
(function () {
    const form = document.getElementById('inviteUserForm');
    const btn = document.getElementById('inviteSubmitBtn');
    if (!form || !btn) return;

    function showToast(message, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(message, type);
        }
    }

    form.addEventListener('submit', async function (e) {
        e.preventDefault();
        const email = (document.getElementById('invite_email') || {}).value || '';
        const roleId = (document.getElementById('invite_role_id') || {}).value || '2';
        const fd = new FormData();
        fd.append('email', email.trim());
        fd.append('role_id', roleId);

        btn.disabled = true;
        const prev = btn.textContent;
        btn.textContent = 'Sending…';

        try {
            const res = await fetch(<?php echo json_encode(APP_URL . '/network/api/users/invite.php', JSON_UNESCAPED_SLASHES); ?>, {
                method: 'POST',
                body: fd,
                credentials: 'same-origin'
            });
            const data = await res.json().catch(function () { return {}; });
            if (res.ok && data.status === 'success') {
                showToast(data.message || 'Invitation sent.', 'success');
                form.reset();
                document.getElementById('invite_role_id').value = '2';
            } else {
                showToast(data.message || 'Invitation failed.', 'error');
            }
        } catch (err) {
            showToast('Network error. Try again.', 'error');
        } finally {
            btn.disabled = false;
            btn.textContent = prev;
        }
    });
})();
</script>

<?php include __DIR__ . '/../footer/footer.php'; ?>
