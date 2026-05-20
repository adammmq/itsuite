    <div id="securePasscodeModal" class="modal-hidden fixed inset-0 overflow-y-auto" style="z-index: 1002;">
        <motion class="flex min-h-full items-center justify-center p-4">
            <div id="securePasscodeOverlay" class="modal-overlay fixed inset-0 bg-black/50 backdrop-blur-sm"></div>
            <div id="securePasscodePanel" class="modal-panel relative w-full max-w-sm bg-zinc-950 rounded-2xl border border-purple-900/50 p-6" style="background: linear-gradient(165deg, #18181f 0%, #0c0c12 100%);">
                <h3 class="text-lg font-semibold text-zinc-100 mb-1">Confidential file access</h3>
                <p class="text-xs text-zinc-400 mb-4">Enter the 6-digit code from your email.</p>
                <input type="text" id="securePasscodeInput" inputmode="numeric" maxlength="6" placeholder="000000" class="block w-full text-center text-2xl tracking-[0.5em] px-4 py-3 border border-zinc-700 rounded-lg bg-zinc-900/80 text-zinc-100 mb-2">
                <p id="securePasscodeError" class="hidden text-sm text-red-400 mb-3"></p>
                <div class="flex justify-end gap-2">
                    <button type="button" id="securePasscodeCancel" class="px-4 py-2 text-sm text-zinc-300 bg-zinc-800 rounded-lg border border-zinc-700">Cancel</button>
                    <button type="button" id="securePasscodeSubmit" class="px-4 py-2 text-sm text-white bg-[#000080] rounded-lg">Verify</button>
                </div>
            </div>
        </div>
    </div>
