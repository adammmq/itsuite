<?php
/** Secure folder sharing UI partial — included from file-manager.php */
?>
                    <?php if (!empty($canShareToUsers) && !empty($shareUsers)): ?>
                    <div class="rounded-xl border border-purple-500/30 bg-purple-950/20 p-4 space-y-3">
                        <label class="flex items-center gap-2 cursor-pointer">
                            <input type="checkbox" id="enableSecureSharing" name="enable_secure_sharing" value="1" class="rounded border-zinc-600 text-purple-600">
                            <span class="text-sm font-medium text-zinc-200">Share folder with staff</span>
                        </label>
                        <motion id="secureSharingFields" class="hidden space-y-3">
                            <input type="search" id="createFolderStaffSearch" placeholder="Search staff..." class="block w-full px-3 py-2 text-sm border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100">
                            <div id="createFolderStaffList" class="max-h-40 overflow-y-auto rounded-lg border border-zinc-700 divide-y divide-zinc-800">
                                <?php foreach ($shareUsers as $su): ?>
                                <label class="create-folder-staff-option flex items-center gap-3 px-3 py-2 cursor-pointer hover:bg-white/5" data-search="<?php echo htmlspecialchars(strtolower((string) ($su['username'] ?? '') . ' ' . (string) ($su['email'] ?? '')), ENT_QUOTES, 'UTF-8'); ?>">
                                    <input type="checkbox" name="staff_ids[]" value="<?php echo (int) ($su['user_id'] ?? 0); ?>" class="rounded border-zinc-600 text-purple-600">
                                    <span class="text-sm text-zinc-200"><?php echo htmlspecialchars((string) ($su['username'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></span>
                                </label>
                                <?php endforeach; ?>
                            </div>
                            <label class="flex gap-2 cursor-pointer"><input type="radio" name="sharing_type" value="public" checked class="text-purple-600"><span class="text-sm text-zinc-200">Public — no passcode</span></label>
                            <label class="flex gap-2 cursor-pointer"><input type="radio" id="sharingPrivateRadio" name="sharing_type" value="private" class="text-purple-600"><span class="text-sm text-zinc-200">Private — AES-256-GCM + email passcode</span></label>
                            <p class="text-[11px] text-zinc-500">After create: use <strong>Get new codes</strong> then <strong>Send passcode emails</strong> in the folder.</p>
                        </div>
                    </div>
                    <?php endif; ?>
