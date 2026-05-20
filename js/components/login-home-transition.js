/**
 * Runs once after login redirect: ripple overlay + staggered dashboard reveal.
 * Triggered by sessionStorage flag set on main/index.php login success.
 */
(function () {
    'use strict';

    var KEY = 'itsuite_login_transition';

    function removeOverlay(overlay) {
        if (overlay && overlay.parentNode) {
            overlay.parentNode.removeChild(overlay);
        }
    }

    function run() {
        var html = document.documentElement;

        if (sessionStorage.getItem(KEY) !== '1') {
            return;
        }
        sessionStorage.removeItem(KEY);

        var overlay = document.getElementById('loginHomeTransitionOverlay');
        var main = document.getElementById('mainContent');

        var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

        if (reduceMotion) {
            html.classList.remove('login-home-transition-boot');
            if (overlay) {
                removeOverlay(overlay);
            }
            if (main) {
                main.classList.remove('login-home-transition--stage', 'login-home-transition--reveal');
            }
            document.body.style.overflow = '';
            return;
        }

        if (!overlay || !main) {
            html.classList.remove('login-home-transition-boot');
            return;
        }

        var fadeAt = 680;
        var removeAt = 1750;

        main.classList.add('login-home-transition--stage');
        overlay.removeAttribute('hidden');
        overlay.setAttribute('aria-hidden', 'false');
        void overlay.offsetHeight;
        html.classList.remove('login-home-transition-boot');
        document.body.style.overflow = 'hidden';

        window.setTimeout(function () {
            overlay.classList.add('login-home-transition--fade-out');
            main.classList.add('login-home-transition--reveal');
            main.classList.remove('login-home-transition--stage');
        }, fadeAt);

        window.setTimeout(function () {
            removeOverlay(overlay);
            main.classList.remove('login-home-transition--reveal');
            document.body.style.overflow = '';
        }, removeAt);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', run);
    } else {
        run();
    }
})();
