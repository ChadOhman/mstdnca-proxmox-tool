/* Reveal control for a saved root password (templates/_reveal_password.html).
   One delegated handler serves every control on the page; the guard keeps it from being bound twice. */
(function () {
    if (window.__revealPasswordBound) { return; }
    window.__revealPasswordBound = true;
    var HIDE_AFTER_MS = 60000;

    function parts(box) {
        return {
            state: box.querySelector('.reveal-state'),
            value: box.querySelector('.reveal-value'),
            show: box.querySelector('.reveal-show'),
            copy: box.querySelector('.reveal-copy'),
            hide: box.querySelector('.reveal-hide'),
            note: box.querySelector('.reveal-note')
        };
    }

    function hide(box, message) {
        var p = parts(box);
        clearTimeout(box._revealTimer);
        p.value.value = '';
        p.value.classList.add('d-none');
        p.copy.classList.add('d-none');
        p.hide.classList.add('d-none');
        p.state.classList.remove('d-none');
        p.show.classList.remove('d-none');
        p.show.disabled = false;
        p.note.textContent = message || 'Each reveal is recorded in the audit log.';
    }

    function show(box) {
        var p = parts(box);
        p.show.disabled = true;
        p.note.textContent = 'Fetching...';
        fetch(box.dataset.revealUrl, {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {'Accept': 'application/json'}
        }).then(function (resp) {
            var type = resp.headers.get('Content-Type') || '';
            if (type.indexOf('application/json') === -1) {
                throw new Error('You are not allowed to view this password, or your session has expired.');
            }
            return resp.json().then(function (data) {
                if (!resp.ok || !data.password) {
                    throw new Error(data.error || 'The password could not be shown.');
                }
                return data;
            });
        }).then(function (data) {
            p.value.value = data.password;
            p.value.classList.remove('d-none');
            p.copy.classList.remove('d-none');
            p.hide.classList.remove('d-none');
            p.state.classList.add('d-none');
            p.show.classList.add('d-none');
            p.note.textContent = 'Shown for one minute. This reveal was recorded in the audit log.';
            box._revealTimer = setTimeout(function () { hide(box, 'Hidden again.'); }, HIDE_AFTER_MS);
        }).catch(function (err) {
            hide(box, err.message);
        });
    }

    document.addEventListener('click', function (event) {
        var button = event.target.closest('.reveal-show, .reveal-copy, .reveal-hide');
        if (!button) { return; }
        var box = button.closest('.reveal-password');
        if (!box) { return; }
        if (button.classList.contains('reveal-show')) {
            show(box);
        } else if (button.classList.contains('reveal-hide')) {
            hide(box);
        } else {
            var p = parts(box);
            var done = function () { p.note.textContent = 'Copied.'; };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(p.value.value).then(done, function () { p.value.select(); });
            } else {
                p.value.select();
            }
        }
    });
})();
