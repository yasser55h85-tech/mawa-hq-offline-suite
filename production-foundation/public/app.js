let csrf = '';
let me = null;
let installPrompt = null;

async function api(path, options = {}) {
  const headers = {'Content-Type':'application/json', ...(options.headers||{})};
  if (csrf && options.method && options.method !== 'GET') headers['X-CSRF-Token'] = csrf;
  const response = await fetch(path,{credentials:'same-origin',...options,headers});
  let data = {};
  try { data = await response.json(); } catch {}
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

async function refresh() {
  const setup = await api('/api/setup/status');
  const meData = await api('/api/me');
  me = meData.user;
  if (meData.csrf) csrf = meData.csrf;
  document.querySelector('#setup').classList.toggle('hidden',!setup.needs_owner);
  document.querySelector('#login').classList.toggle('hidden',!!setup.needs_owner || !!me);
  document.querySelector('#app').classList.toggle('hidden',!me);
  document.querySelector('#logout').classList.toggle('hidden',!me);
  if (!me) return;
  document.querySelector('#me').textContent = `${me.name} — ${me.role} — ${me.email}`;
  document.querySelector('#staffCard').classList.toggle('hidden',!['owner','manager','hr'].includes(me.role));
  document.querySelector('#auditCard').classList.toggle('hidden',!['owner','auditor','manager'].includes(me.role));
  await loadTasks();
  await loadEmployees();
  await loadAudit();
}

async function loadTasks() {
  const data = await api('/api/tasks');
  document.querySelector('#taskSummary').textContent = `${data.tasks.length} مهمة مسجلة`;
}

async function loadEmployees() {
  if (!['owner','manager','hr'].includes(me.role)) return;
  try {
    const data = await api('/api/employees');
    document.querySelector('#employeeList').innerHTML = '<table><thead><tr><th>الاسم</th><th>البريد</th><th>القسم</th><th>الدور</th></tr></thead><tbody>' +
      data.employees.map(e => `<tr><td>${escapeHtml(e.name)}</td><td>${escapeHtml(e.email)}</td><td>${escapeHtml(e.department)}</td><td>${escapeHtml(e.title)}</td></tr>`).join('') +
      '</tbody></table>';
  } catch (error) {}
}

async function loadAudit() {
  if (!['owner','auditor','manager'].includes(me.role)) return;
  try {
    const data = await api('/api/audit');
    document.querySelector('#audit').innerHTML = '<table><thead><tr><th>الوقت</th><th>الإجراء</th><th>النتيجة</th><th>الهدف</th></tr></thead><tbody>' +
      data.audit.slice(0,100).map(a => `<tr><td>${escapeHtml(a.created_at)}</td><td>${escapeHtml(a.action)}</td><td>${escapeHtml(a.outcome)}</td><td>${escapeHtml(a.target_type||'')}</td></tr>`).join('') +
      '</tbody></table>';
  } catch (error) {}
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g,c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

document.querySelector('#setupBtn').onclick = async () => {
  try {
    const data = await api('/api/setup/owner',{method:'POST',body:JSON.stringify({
      name:ownerName.value.trim(),email:ownerEmail.value.trim(),password:ownerPassword.value
    })});
    csrf=data.csrf; await refresh();
  } catch (error) { alert(error.message); }
};

document.querySelector('#loginBtn').onclick = async () => {
  try {
    const data = await api('/api/login',{method:'POST',body:JSON.stringify({
      email:loginEmail.value.trim(),password:loginPassword.value
    })});
    csrf=data.csrf; await refresh();
  } catch (error) { alert(error.message); }
};

document.querySelector('#logout').onclick = async () => {
  await api('/api/logout',{method:'POST',body:'{}'});
  csrf=''; await refresh();
};

document.querySelector('#addEmployee').onclick = async () => {
  try {
    await api('/api/employees',{method:'POST',body:JSON.stringify({
      name:empName.value,email:empEmail.value,department:empDepartment.value,title:empTitle.value,
      role:empRole.value,temporary_password:empPassword.value
    })});
    empName.value=empEmail.value=empDepartment.value=empTitle.value=empPassword.value='';
    await loadEmployees();
  } catch (error) { alert(error.message); }
};

document.querySelector('#addTask').onclick = async () => {
  try {
    await api('/api/tasks',{method:'POST',body:JSON.stringify({
      title:taskTitle.value,description:taskDescription.value,priority:taskPriority.value,
      assignee_id:taskAssignee.value ? Number(taskAssignee.value) : null
    })});
    taskTitle.value=taskDescription.value='';
    await loadTasks();
  } catch (error) { alert(error.message); }
};

window.addEventListener('beforeinstallprompt', event => {
  event.preventDefault(); installPrompt=event; installBtn.hidden=false;
});
installBtn.onclick = async () => {
  if (!installPrompt) {
    alert('على iPhone: مشاركة ← إضافة إلى الشاشة الرئيسية. على Chrome/Edge: قائمة المتصفح ← تثبيت التطبيق.');
    return;
  }
  installPrompt.prompt(); await installPrompt.userChoice; installPrompt=null; installBtn.hidden=true;
};
window.addEventListener('appinstalled',()=>{installBtn.hidden=true});
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(()=>{});
refresh();
