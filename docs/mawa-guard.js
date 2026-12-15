(() => {
  const SESSION_KEY = 'mawa_hq_session_v1';
  const USERS_KEY = 'mawa_hq_users_v1';
  const OWNER_TABS = new Set([
    'overview','office','directives','files','algorithms','departments','roster','hierarchy',
    'training','finance','cyber','vault','legal','reports','vacancies','workshop','hr',
    'social','visits','conferences','academy','faq','audit','settings'
  ]);
  const EMPLOYEE_TABS = new Set(['overview','office','directives','files','training','faq','reports']);

  const loadUsers = () => {
    try { return JSON.parse(localStorage.getItem(USERS_KEY)) || []; }
    catch { return []; }
  };
  const saveUsers = (users) => localStorage.setItem(USERS_KEY, JSON.stringify(users));
  const loadSession = () => {
    try {
      const value = JSON.parse(sessionStorage.getItem(SESSION_KEY));
      if (value && value.expiresAt > Date.now()) return value;
    } catch {}
    return null;
  };
  const sha256 = async (text) => {
    const bytes = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  };

  const style = document.createElement('style');
  style.textContent = `
    #mawaLoginOverlay{position:fixed;inset:0;z-index:9999;display:grid;place-items:center;padding:18px;background:rgba(4,8,13,.96);direction:rtl}
    #mawaLoginOverlay[hidden]{display:none}
    .mawa-auth-card{width:min(440px,100%);background:#0f1621;border:1px solid #26374d;border-radius:16px;padding:22px;box-shadow:0 24px 80px rgba(0,0,0,.5)}
    .mawa-auth-card h2{margin:0 0 6px;color:#f1f5f9}.mawa-auth-card p,.mawa-auth-card small{color:#94a3b8}
    .mawa-auth-card label{display:grid;gap:6px;margin-top:12px;color:#cbd5e1;font-size:13px}
    .mawa-auth-card input{width:100%;border:1px solid #334155;border-radius:10px;background:#070b10;color:#fff;padding:12px;direction:ltr}
    .mawa-auth-card button{width:100%;border:0;border-radius:10px;background:#2dd4bf;color:#07110f;padding:12px;font-weight:800;margin-top:14px;cursor:pointer}
    #mawaUserBar{position:fixed;left:12px;bottom:72px;z-index:9000;display:flex;gap:8px;align-items:center;background:#0f1621;border:1px solid #26374d;border-radius:999px;padding:7px 10px;font-size:12px}
    #mawaUserBar button{border:0;border-radius:999px;background:#334155;color:#fff;padding:6px 9px;cursor:pointer}
  `;
  document.head.appendChild(style);

  const overlay = document.createElement('div');
  overlay.id = 'mawaLoginOverlay';
  overlay.innerHTML = `
    <div class="mawa-auth-card">
      <h2>تسجيل دخول MAWA HQ</h2>
      <p>واجهة أوفلاين تجريبية؛ المصادقة والبيانات محلية وليست مصادقة سحابية إنتاجية.</p>
      <label>البريد الإلكتروني<input id="mawaEmail" type="email" autocomplete="username"></label>
      <label>كلمة المرور<input id="mawaPassword" type="password" autocomplete="current-password"></label>
      <button id="mawaLoginBtn" type="button">دخول / إعداد المالك لأول تشغيل</button>
      <small id="mawaAuthError" role="alert"></small>
    </div>`;
  document.body.appendChild(overlay);

  function applyPermissions() {
    const current = loadSession();
    if (!current) return;
    const allowed = current.role === 'owner' ? OWNER_TABS : EMPLOYEE_TABS;
    document.querySelectorAll('[data-tab]').forEach((element) => {
      const tab = element.getAttribute('data-tab');
      element.hidden = Boolean(tab && !allowed.has(tab));
    });
  }

  async function addEmployee() {
    const name = prompt('اسم الموظف الجديد');
    if (!name) return;
    const email = prompt('البريد الإلكتروني');
    if (!email) return;
    const password = prompt('كلمة مرور أولية مؤقتة');
    if (!password) return;
    if (password.length < 12) {
      alert('كلمة المرور المؤقتة يجب ألا تقل عن 12 حرفاً');
      return;
    }
    const users = loadUsers();
    if (users.some((item) => item.email.toLowerCase() === email.toLowerCase())) {
      alert('البريد مسجل مسبقاً');
      return;
    }
    users.push({
      id: 'employee-' + Date.now(),
      name,
      email: email.toLowerCase(),
      role: 'employee',
      passwordHash: await sha256(password),
      permissions: [...EMPLOYEE_TABS],
      revoked: false
    });
    saveUsers(users);
    alert('تمت إضافة موظف بصلاحيات محدودة.');
  }

  function showUserBar() {
    const current = loadSession();
    if (!current) return;
    let bar = document.getElementById('mawaUserBar');
    if (!bar) {
      bar = document.createElement('div');
      bar.id = 'mawaUserBar';
      document.body.appendChild(bar);
    }
    bar.innerHTML = `<span>${current.name} · ${current.role === 'owner' ? 'مالك' : 'موظف محدود'}</span>`;
    if (current.role === 'owner') {
      const add = document.createElement('button');
      add.type = 'button';
      add.textContent = 'إضافة موظف';
      add.onclick = addEmployee;
      bar.appendChild(add);
    }
    const logout = document.createElement('button');
    logout.type = 'button';
    logout.textContent = 'خروج';
    logout.onclick = () => {
      sessionStorage.removeItem(SESSION_KEY);
      location.reload();
    };
    bar.appendChild(logout);
  }

  document.getElementById('mawaLoginBtn').onclick = async () => {
    const email = document.getElementById('mawaEmail').value.trim().toLowerCase();
    const password = document.getElementById('mawaPassword').value;
    const error = document.getElementById('mawaAuthError');
    if (!email || password.length < 12) {
      error.textContent = 'استخدم بريداً صالحاً وكلمة مرور لا تقل عن 12 حرفاً';
      return;
    }
    const passwordHash = await sha256(password);
    let users = loadUsers();
    let account;
    if (!users.length) {
      account = {
        id: 'owner-' + Date.now(),
        name: 'مالك MAWA',
        email,
        role: 'owner',
        passwordHash,
        permissions: ['*'],
        revoked: false
      };
      users = [account];
      saveUsers(users);
    } else {
      account = users.find((item) =>
        item.email.toLowerCase() === email &&
        item.passwordHash === passwordHash &&
        !item.revoked
      );
    }
    if (!account) {
      error.textContent = 'بيانات الدخول غير صحيحة';
      return;
    }
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({
      id: account.id,
      name: account.name,
      email: account.email,
      role: account.role,
      permissions: account.permissions,
      expiresAt: Date.now() + 8 * 60 * 60 * 1000
    }));
    overlay.hidden = true;
    applyPermissions();
    showUserBar();
  };

  document.addEventListener('click', (event) => {
    const element = event.target.closest('[data-tab]');
    if (!element) return;
    const current = loadSession();
    if (!current) {
      event.preventDefault();
      event.stopPropagation();
      overlay.hidden = false;
      return;
    }
    const tab = element.getAttribute('data-tab');
    const allowed = current.role === 'owner' ? OWNER_TABS : EMPLOYEE_TABS;
    if (!allowed.has(tab)) {
      event.preventDefault();
      event.stopPropagation();
      alert('هذه الصلاحية مقتصرة على المالك.');
    }
  }, true);

  if (loadSession()) {
    overlay.hidden = true;
    applyPermissions();
    showUserBar();
  }
})();
