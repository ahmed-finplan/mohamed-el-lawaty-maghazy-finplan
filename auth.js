/* Recon Hub login gate — username/password created by the owner on first run.
   Honest scope: this is an access deterrent on a static GitHub Pages site.
   The site files are public/downloadable; real code secrecy needs private
   hosting with server-side auth (see PRIVACY-LOCK.md). The password itself
   is never stored or sent anywhere: only a salted PBKDF2 hash stays in this
   browser's localStorage, per device. */
(function () {
  'use strict';
  var CRED_KEY = 'rh_auth_v1', SESS_KEY = 'rh_auth_session_v1', ITER = 150000;
  var CACHE = '20261214trial3';
  /* Only XLSX is needed to restore data; pdf/pptx load lazily on first use
     (or idle preload) instead of blocking every refresh. */
  var CDN = [
    ['https://cdn.jsdelivr.net/npm/@e965/xlsx@0.20.3/dist/xlsx.full.min.js', 'sha384-EnyY0/GSHQGSxSgMwaIPzSESbqoOLSexfnSMN2AP+39Ckmn92stwABZynq1JyzdT']
  ];
  var LAZY = {
    pdf: ['https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/pdf.min.js', 'sha384-/1qUCSGwTur9vjf/z9lmu/eCUYbpOTgSjmpbMQZ1/CtX2v/WcAIKqRv+U1DUCG6e', 'pdfjsLib'],
    pptx: ['https://cdn.jsdelivr.net/npm/pptxgenjs@3.12.0/dist/pptxgen.bundle.js', 'sha384-Cck14aA9cifjYolcnjebXRfWGkz5ltHMBiG4px/j8GS+xQcb7OhNQWZYyWjQ+UwQ', 'PptxGenJS']
  };
  var lazyP = {};
  function loadLib(name) {
    var L = LAZY[name]; if (!L) return Promise.reject(new Error(name));
    if (window[L[2]]) return Promise.resolve(window[L[2]]);
    if (!lazyP[name]) lazyP[name] = new Promise(function (ok, no) {
      var s = document.createElement('script'); s.src = L[0]; s.integrity = L[1]; s.crossOrigin = 'anonymous';
      s.onload = function () { ok(window[L[2]]); };
      s.onerror = function () { lazyP[name] = null; no(new Error(name + ' library failed to load')); };
      document.body.appendChild(s);
    });
    return lazyP[name];
  }
  var APP = ['i18n.js','core.js','demo.js','acct.js','chart-map.js','pq.js','acct-ui.js','merge-ui.js','autolink-ui.js','guides.js','api-providers.js','connect-ui.js','stmt-ui.js','home-ui.js','contracts-ui.js','sales-ui.js','coll-ui.js','exp-ui.js','daftra-currency.js','import-ui.js','guide-ui.js','nav-ui.js','app.js','menu.js','shared-ui.js','demo-guard.js'];

  function subtle() { var c = (typeof crypto !== 'undefined') ? crypto : null; return c && c.subtle ? c.subtle : null; }
  function b64(buf) { var s = '', b = new Uint8Array(buf); for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return (typeof btoa !== 'undefined' ? btoa(s) : Buffer.from(s, 'binary').toString('base64')); }
  function unb64(s) { var bin = (typeof atob !== 'undefined' ? atob(s) : Buffer.from(s, 'base64').toString('binary')); var b = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i); return b; }
  function randSalt() { var b = new Uint8Array(16); crypto.getRandomValues(b); return b64(b.buffer); }
  function hashPw(password, saltB64, iter) {
    var enc = new TextEncoder();
    return subtle().importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']).then(function (k) {
      return subtle().deriveBits({ name: 'PBKDF2', salt: unb64(saltB64), iterations: iter || ITER, hash: 'SHA-256' }, k, 256);
    }).then(b64);
  }
  function makeCred(user, password) {
    var salt = randSalt();
    return hashPw(password, salt, ITER).then(function (h) {
      return { v: 1, user: String(user).trim(), salt: salt, hash: h, iter: ITER, algo: 'PBKDF2-SHA256', created: new Date().toISOString() };
    });
  }
  function verifyCred(cred, user, password) {
    if (!cred || String(user).trim() !== cred.user) return Promise.resolve(false);
    return hashPw(password, cred.salt, cred.iter).then(function (h) {
      var a = unb64(h), b = unb64(cred.hash); if (a.length !== b.length) return false;
      var d = 0; for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0;
    });
  }
  var api = { makeCred: makeCred, verifyCred: verifyCred, hashPw: hashPw, CRED_KEY: CRED_KEY, SESS_KEY: SESS_KEY };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; return; }
  window.RH_AUTH = api; window.__RHLIB = loadLib;

  function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { if (v == null) { localStorage.removeItem(k); return true; } localStorage.setItem(k, v); return localStorage.getItem(k) === v; } catch (e) { return false; } }
  function cookieGet(k) { try { var m = document.cookie.match(new RegExp('(?:^|; )' + k + '=([^;]*)')); return m ? decodeURIComponent(m[1]) : null; } catch (e) { return null; } }
  function cookieSet(k, v) { try { document.cookie = k + '=' + (v == null ? '' : encodeURIComponent(v)) + '; path=/; max-age=' + (v == null ? 0 : 31536000) + '; SameSite=Lax' + (location.protocol === 'https:' ? '; Secure' : ''); return v == null || cookieGet(k) === v; } catch (e) { return false; } }
  function storageOk() { var t = 'rh_storage_test'; var ok = lsSet(t, '1'); lsSet(t, null); return ok; }
  function saveCred(c) { var v = JSON.stringify(c); var a = lsSet(CRED_KEY, v); var b = cookieSet(CRED_KEY, v); return a || b; }
  function clearCred() { lsSet(CRED_KEY, null); cookieSet(CRED_KEY, null); }
  function ssGet(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }
  function ssSet(k, v) { try { if (v == null) sessionStorage.removeItem(k); else sessionStorage.setItem(k, v); } catch (e) {} }
  function langAr() { try { return (localStorage.getItem('lang') || 'ar') === 'ar'; } catch (e) { return true; } }
  function TT(ar, en) { return langAr() ? ar : en; }
  function cred() { try { var v = lsGet(CRED_KEY); if (!v) { v = cookieGet(CRED_KEY); if (v) lsSet(CRED_KEY, v); } var c = JSON.parse(v || 'null'); return (c && c.user && c.hash && c.salt) ? c : null; } catch (e) { return null; } }
  function unlocked() { var c = cred(); return !!(c && ssGet(SESS_KEY) === c.user); }
  /* z88 limited demo/share link: ?demo=1&pages=home,acct:cls,...
     Fixed demo login (hash only here); owner picks allowed pages in
     Settings and the link carries them. Demo storage is in-memory and
     IndexedDB is blocked, so real data/settings/keys are unreachable. */
  var DEMO_CRED = { user: 'AhmedElmoghazy', salt: '75iOdnMLtl5p77mpElUqkQ==', hash: 'vlZJ8FhI6foV33hcWu/Z8+WvXmWsxby26FL2hY616XM=', iter: ITER };
  var DEMO_Q = null;
  DEMO_Q = { pages: 'home,conn,acct:tb,jst,pinc,pins,acs,coll,pincc,projd,pinct,sales,pindb,guide' }; /* trial copy: limited always, no URL switch to full */
  function demoUnlocked() { return !!(DEMO_Q && ssGet(SESS_KEY) === 'demo'); }
  function isolateDemoStorage() {
    function mem() { var m = {}; return { getItem: function (k) { return k in m ? m[k] : null; },
      setItem: function (k, v) { m[k] = String(v); }, removeItem: function (k) { delete m[k]; },
      clear: function () { m = {}; }, key: function (i) { return Object.keys(m)[i] || null; },
      get length() { return Object.keys(m).length; } }; }
    try { Object.defineProperty(window, 'localStorage', { value: mem(), configurable: true }); } catch (e) {}
    try { Object.defineProperty(window, 'sessionStorage', { value: mem(), configurable: true }); } catch (e) {}
    try { Object.defineProperty(window, 'indexedDB', { value: undefined, configurable: true }); } catch (e) {}
    window.__RH_DEMO = DEMO_Q;
  }


  /* z58 root-cache self-heal: GitHub Pages/browser may serve a stale index/auth
     at the root URL while index.html?v=... is fresh. Fetch index no-store, and if
     it references a newer CACHE, reload once with that version in the URL. */
  (function () { try {
    if (sessionStorage.getItem('rh_ver_check') === CACHE) return;
    fetch('index.html?cb=' + Date.now(), { cache: 'no-store' }).then(function (r) { return r.text(); }).then(function (t) {
      var m = /auth\.js\?v=([0-9a-z]+)/i.exec(t); if (!m) return;
      sessionStorage.setItem('rh_ver_check', CACHE);
      if (m[1] !== CACHE && sessionStorage.getItem('rh_ver_reload') !== m[1]) {
        sessionStorage.setItem('rh_ver_reload', m[1]);
        location.replace(location.pathname + '?v=' + m[1]);
      }
    }).catch(function () {});
  } catch (e) {} })();
  var loaded = false;
  function loadApp() {
    if (loaded) return; loaded = true;
    var gate = document.getElementById('rh-auth-gate'); if (gate) gate.remove();
    document.body.classList.remove('rh-locked');
    var seq = CDN.map(function (x) { return { src: x[0], integrity: x[1] }; })
      .concat(APP.map(function (f) { return { src: f + '?v=' + CACHE }; }));
    /* Download all scripts in parallel; async=false preserves the exact
       execution order, so dependencies still initialise as before. The old
       one-by-one chain paid a network round-trip per file on every refresh. */
    var left = seq.length;
    function done() {
      if (--left > 0) return;
      /* scripts loaded after unlock missed the real page events; replay them */
      try { document.dispatchEvent(new Event('DOMContentLoaded')); } catch (e) {}
      try { window.dispatchEvent(new Event('load')); } catch (e) {}
      addLockButtons();
      var idle = window.requestIdleCallback || function (f) { setTimeout(f, 3000); };
      idle(function () { loadLib('pdf').catch(function () {}); loadLib('pptx').catch(function () {}); });
    }
    seq.forEach(function (x) {
      var s = document.createElement('script'); s.src = x.src; s.async = false;
      if (x.integrity) { s.integrity = x.integrity; s.crossOrigin = 'anonymous'; }
      s.onload = done; s.onerror = done;
      document.body.appendChild(s);
    });
  }
  function lock() { ssSet(SESS_KEY, null); location.reload(); }
  api.lock = lock;

  function addLockButtons() {
    if (document.getElementById('rh-lock-btn')) return;
    var h = document.querySelector('header'); if (!h) return;
    var b = document.createElement('button'); b.id = 'rh-lock-btn'; b.type = 'button';
    b.textContent = TT('🔒 قفل / خروج', '🔒 Lock / sign out'); b.title = TT('قفل الأداة وتسجيل الخروج من هذا المتصفح', 'Lock the tool and sign out of this browser');
    b.style.cssText = 'margin:6px;padding:6px 14px;border-radius:8px;border:1px solid #d4a72c;background:#14285a;color:#fff;cursor:pointer;font:inherit';
    b.onclick = lock; h.appendChild(b);
    var idle = setTimeout(lock, 30 * 60 * 1000);
    ['click', 'keydown', 'touchstart'].forEach(function (ev) {
      document.addEventListener(ev, function () { clearTimeout(idle); idle = setTimeout(lock, 30 * 60 * 1000); }, { passive: true });
    });
  }

  function privacyTxt() { return TT('تنبيه صريح: الأداة مستضافة على GitHub Pages، وملفات أي موقع ثابت عامة وقابلة للتنزيل مهما كان القفل. قفل الدخول ده بيمنع فتح الأداة وبيانات هذا المتصفح من غير اسم المستخدم وكلمة السر، لكنه مش إخفاء للكود. إخفاء الكود فعليًا يحتاج استضافة خاصة بتحقق من جهة الخادم (Cloudflare Access أو خادم خاص)، وخطوات النقل موجودة في الإعدادات بعد الدخول.', 'Explicit notice: this tool is hosted on GitHub Pages, and static site files are public and downloadable whatever the lock. This login lock prevents opening the tool and this browser data without the username and password, but it does not hide the code. Truly hiding code needs private hosting with server-side authentication (Cloudflare Access or a private server); migration steps are in Settings after sign-in.'); }
  function gate() {
    document.body.classList.add('rh-locked');
    var st = document.createElement('style');
    st.textContent = 'body.rh-locked header,body.rh-locked main,body.rh-locked #toast{display:none!important}'
      + '#rh-auth-gate{position:fixed;inset:0;background:#0e1d42;color:#fff;display:flex;align-items:center;justify-content:center;z-index:99999;font-family:inherit;padding:16px;box-sizing:border-box}'
      + '#rh-auth-gate .card{background:#fff;color:#14285a;border-radius:14px;padding:24px;max-width:430px;width:100%;box-shadow:0 10px 40px rgba(0,0,0,.4)}'
      + '#rh-auth-gate h2{margin:0 0 6px}#rh-auth-gate label{display:block;margin:12px 0 4px;font-weight:600}'
      + '#rh-auth-gate input{width:100%;padding:10px;border:1px solid #b9c2d6;border-radius:8px;box-sizing:border-box;font:inherit}'
      + '#rh-auth-gate button.go{width:100%;margin-top:16px;padding:12px;border:0;border-radius:8px;background:#14285a;color:#fff;font:inherit;font-weight:700;cursor:pointer}'
      + '#rh-auth-gate .err{color:#b00020;min-height:1.4em;margin-top:8px}#rh-auth-gate .note{font-size:.85em;line-height:1.8;color:#445;margin-top:14px}'
      + '#rh-auth-gate a{color:#14285a}';
    document.head.appendChild(st);
    var first = false;
    var d = document.createElement('div'); d.id = 'rh-auth-gate';
    d.innerHTML = '<div class="card" role="dialog" aria-modal="true" aria-label="' + TT('تسجيل الدخول', 'Sign in') + '">'
      + '<h2>🔐 ' + TT('Mohamed El Lawaty Maghazy FinPlan', 'Mohamed El Lawaty Maghazy FinPlan') + '</h2>'
      + '<div>' + (first
        ? TT('أول مرة على هذا المتصفح: أنشئ اسم مستخدم وكلمة سر خاصة بك. هتتخزن بصمة مشفرة منها في هذا المتصفح فقط، ومش هتتبعت لأي مكان. كل جهاز أو متصفح جديد هيطلب إنشاءها من جديد.', 'First time in this browser: create your own username and password. Only a hashed fingerprint is stored in this browser; it is sent nowhere. Each new device or browser asks you to create it again.')
        : DEMO_Q ? TT('سجّل الدخول باسم المستخدم وكلمة السر اللي وصلتك.', 'Sign in with the username and password you received.') : TT('سجّل الدخول باسم المستخدم وكلمة السر اللي أنشأتها على هذا المتصفح.', 'Sign in with the username and password you created in this browser.')) + '</div>'
      + '<label for="rh-auth-user">' + TT('اسم المستخدم', 'Username') + '</label><input id="rh-auth-user" autocomplete="username" dir="auto">'
      + '<label for="rh-auth-pass">' + TT('كلمة السر', 'Password') + '</label><input id="rh-auth-pass" type="password" autocomplete="' + (first ? 'new-password' : 'current-password') + '">'
      + (first ? '<label for="rh-auth-pass2">' + TT('تأكيد كلمة السر', 'Confirm password') + '</label><input id="rh-auth-pass2" type="password" autocomplete="new-password">' : '')
      + '<button type="button" class="go" id="rh-auth-go">' + (first ? TT('إنشاء القفل والدخول', 'Create lock and sign in') : TT('دخول', 'Sign in')) + '</button>'
      + '<div class="err" id="rh-auth-err" role="alert"></div>'
      + (first ? '' : '<div class="note"><a href="#" id="rh-auth-reset">' + TT('نسيت كلمة السر؟ إعادة تعيين قفل هذا المتصفح', 'Forgot password? Reset this browser lock') + '</a> ' + TT('(البيانات المحمّلة مش هتتمسح، لكن أي حد معاه الجهاز يقدر يعمل كده، فخلي قفل الجهاز نفسه قوي).', '(Loaded data is not deleted, but anyone with the device can do this, so keep the device lock itself strong).') + '</div>')
      + (storageOk() ? '' : '<div class="err">' + TT('⚠ المتصفح ده حاجب التخزين أو فاتح في وضع خاص/داخل تطبيق، فالقفل مش هيتخزن وهيطلب إنشاء كل مرة. افتح الرابط في متصفح الموبايل نفسه (Chrome) مش من جوه تطبيق، واقفل الوضع الخاص.', '⚠ This browser blocks storage or is private/in-app, so the lock cannot be saved and will ask to create it every time. Open the link in the phone browser itself (Chrome), not inside an app, and turn off private mode.') + '</div>')
      + '<div class="note">' + privacyTxt() + '</div></div>';
    document.body.appendChild(d);
    var user = d.querySelector('#rh-auth-user'), pass = d.querySelector('#rh-auth-pass'),
        pass2 = d.querySelector('#rh-auth-pass2'), err = d.querySelector('#rh-auth-err');
    function submit() {
      err.textContent = '';
      if (!subtle()) { err.textContent = TT('المتصفح ده مش بيدعم التشفير المطلوب (لازم اتصال HTTPS).', 'This browser does not support the required encryption (HTTPS needed).'); return; }
      if (first) {
        if (!user.value.trim()) { err.textContent = TT('اكتب اسم مستخدم.', 'Enter a username.'); return; }
        if (pass.value.length < 8) { err.textContent = TT('كلمة السر لازم تكون 8 حروف أو أكتر.', 'Password must be at least 8 characters.'); return; }
        if (pass.value !== pass2.value) { err.textContent = TT('كلمتا السر مش متطابقتين.', 'Passwords do not match.'); return; }
        makeCred(user.value, pass.value).then(function (c) {
          if (!saveCred(c) || !cred()) { err.textContent = TT('⚠ مقدرناش نحفظ القفل: المتصفح حاجب التخزين. افتح الرابط في Chrome نفسه مش من جوه تطبيق، واقفل الوضع الخاص، وحاول تاني.', '⚠ Could not save the lock: this browser blocks storage. Open the link in Chrome itself, not inside an app, turn off private mode, and retry.'); return; }
          ssSet(SESS_KEY, c.user); loadApp();
        });
      } else if (DEMO_Q) {
        verifyCred(DEMO_CRED, user.value, pass.value).then(function (ok) {
          if (ok) { ssSet(SESS_KEY, 'demo'); isolateDemoStorage(); loadApp(); }
          else { err.textContent = TT('اسم المستخدم أو كلمة السر غلط.', 'Wrong username or password.'); pass.value = ''; pass.focus(); }
        });
      } else {
        verifyCred(cred(), user.value, pass.value).then(function (ok) {
          if (ok) { ssSet(SESS_KEY, cred().user); loadApp(); }
          else { err.textContent = TT('اسم المستخدم أو كلمة السر غلط.', 'Wrong username or password.'); pass.value = ''; pass.focus(); }
        });
      }
    }
    d.querySelector('#rh-auth-go').onclick = submit;
    d.addEventListener('keydown', function (e) { if (e.key === 'Enter') submit(); });
    var reset = d.querySelector('#rh-auth-reset');
    if (reset) reset.onclick = function (e) {
      e.preventDefault();
      if (confirm(TT('إعادة تعيين قفل هذا المتصفح؟ هتنشئ اسم مستخدم وكلمة سر جداد. البيانات المحمّلة والإعدادات مش هتتمسح.', 'Reset this browser lock? You will create a new username and password. Loaded data and settings are not deleted.'))) {
        clearCred(); ssSet(SESS_KEY, null); location.reload();
      }
    };
    user.focus();
  }

  if (demoUnlocked()) { isolateDemoStorage(); loadApp(); } else if (!DEMO_Q && unlocked()) loadApp(); else gate();
})();
