let isSignup = false;
let currentShareDocId = null;

const alertBox = document.getElementById('alert-box');
function showAlert(msg, isError = false) {
  alertBox.textContent = msg;
  alertBox.className = isError ? 'alert error' : 'alert';
  setTimeout(() => alertBox.classList.add('hidden'), 4000);
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

// Auth tabs
document.getElementById('tab-login').addEventListener('click', () => {
  isSignup = false;
  document.getElementById('tab-login').classList.add('active');
  document.getElementById('tab-signup').classList.remove('active');
  document.getElementById('name-group').classList.add('hidden');
  document.getElementById('auth-submit').textContent = 'Login';
});

document.getElementById('tab-signup').addEventListener('click', () => {
  isSignup = true;
  document.getElementById('tab-signup').classList.add('active');
  document.getElementById('tab-login').classList.remove('active');
  document.getElementById('name-group').classList.remove('hidden');
  document.getElementById('auth-submit').textContent = 'Create Account';
});

document.getElementById('auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const email = document.getElementById('auth-email').value;
    const password = document.getElementById('auth-password').value;
    const name = document.getElementById('auth-name').value;
    const endpoint = isSignup ? '/api/auth/signup' : '/api/auth/login';
    const body = isSignup ? { name, email, password } : { email, password };

    const { user } = await api(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    enterDashboard(user);
  } catch (err) {
    showAlert(err.message, true);
  }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST' });
  location.reload();
});

function enterDashboard(user) {
  document.getElementById('auth-section').classList.add('hidden');
  document.getElementById('dashboard-section').classList.remove('hidden');
  document.getElementById('user-bar').classList.remove('hidden');
  document.getElementById('user-email').textContent = `${user.name} (${user.email})`;
  loadDocuments();
  loadAuditLogs();
}

// Upload
document.getElementById('upload-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fileInput = document.getElementById('doc-file');
  if (!fileInput.files[0]) return;

  const formData = new FormData();
  formData.append('title', document.getElementById('doc-title').value);
  formData.append('file', fileInput.files[0]);

  try {
    await api('/api/documents/upload', { method: 'POST', body: formData });
    showAlert('Document uploaded securely');
    e.target.reset();
    loadDocuments();
    loadAuditLogs();
  } catch (err) {
    showAlert(err.message, true);
  }
});

async function loadDocuments() {
  const { owned, shared } = await api('/api/documents');
  const ownedEl = document.getElementById('owned-list');
  const sharedEl = document.getElementById('shared-list');

  ownedEl.innerHTML = owned.length === 0 ? '<p class="muted">No documents uploaded yet.</p>' : '';
  owned.forEach((doc) => {
    const div = document.createElement('div');
    div.className = 'doc-item';
    div.innerHTML = `
      <div>
        <strong>${doc.title}</strong> <span class="badge">${doc.original_filename}</span>
        <div class="muted">${(doc.size_bytes / 1024).toFixed(1)} KB</div>
      </div>
      <div class="doc-actions">
        <a class="btn btn-secondary" href="/api/documents/${doc.id}/view" target="_blank">View</a>
        <a class="btn btn-secondary" href="/api/documents/${doc.id}/download">Download</a>
        <button class="btn btn-primary share-btn">Share / Revoke</button>
        <button class="btn btn-danger del-btn">Delete</button>
      </div>
    `;
    div.querySelector('.share-btn').addEventListener('click', () => openShareModal(doc.id, doc.title));
    div.querySelector('.del-btn').addEventListener('click', async () => {
      await api(`/api/documents/${doc.id}`, { method: 'DELETE' });
      showAlert('Document deleted');
      loadDocuments();
      loadAuditLogs();
    });
    ownedEl.appendChild(div);
  });

  sharedEl.innerHTML = shared.length === 0 ? '<p class="muted">No documents shared with you.</p>' : '';
  shared.forEach((doc) => {
    const div = document.createElement('div');
    div.className = 'doc-item';
    const downloadBtn = doc.permission === 'download'
      ? `<a class="btn btn-secondary" href="/api/documents/${doc.id}/download">Download</a>`
      : `<button class="btn btn-secondary" disabled title="View-only permission">Download Locked</button>`;
    div.innerHTML = `
      <div>
        <strong>${doc.title}</strong> <span class="badge">${doc.permission.toUpperCase()}</span>
        <div class="muted">Owner: ${doc.owner_name} (${doc.owner_email})</div>
      </div>
      <div class="doc-actions">
        <a class="btn btn-secondary" href="/api/documents/${doc.id}/view" target="_blank">View</a>
        ${downloadBtn}
      </div>
    `;
    sharedEl.appendChild(div);
  });
}

// Share Modal & Instant Revoke
async function openShareModal(docId, title) {
  currentShareDocId = docId;
  document.getElementById('modal-doc-title').textContent = `Share: ${title}`;
  document.getElementById('share-modal').classList.remove('hidden');
  await refreshActiveShares();
}

document.getElementById('close-modal-btn').addEventListener('click', () => {
  document.getElementById('share-modal').classList.add('hidden');
});

document.getElementById('share-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const email = document.getElementById('share-email').value;
    const permission = document.getElementById('share-perm').value;
    await api(`/api/documents/${currentShareDocId}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, permission }),
    });
    showAlert('Access granted');
    e.target.reset();
    await refreshActiveShares();
    loadAuditLogs();
  } catch (err) {
    showAlert(err.message, true);
  }
});

async function refreshActiveShares() {
  const { shares } = await api(`/api/documents/${currentShareDocId}/shares`);
  const listEl = document.getElementById('active-shares-list');
  listEl.innerHTML = shares.length === 0 ? '<p class="muted">Not shared with anyone yet.</p>' : '';

  shares.forEach((s) => {
    const row = document.createElement('div');
    row.className = 'doc-item';
    row.innerHTML = `
      <div><strong>${s.name}</strong> (${s.email}) — <span class="badge">${s.permission}</span></div>
      <button class="btn btn-danger revoke-btn">Revoke Now</button>
    `;
    row.querySelector('.revoke-btn').addEventListener('click', async () => {
      await api(`/api/documents/${currentShareDocId}/share/${s.user_id}`, { method: 'DELETE' });
      showAlert('Access revoked immediately');
      await refreshActiveShares();
      loadAuditLogs();
    });
    listEl.appendChild(row);
  });
}

// Audit Logs & Chain Verification
async function loadAuditLogs() {
  const { logs } = await api('/api/audit');
  const tbody = document.getElementById('audit-body');
  tbody.innerHTML = logs.map((l) => `
    <tr>
      <td>#${l.id}</td>
      <td>${new Date(l.created_at).toLocaleString()}</td>
      <td>${l.actor_email || 'System'}</td>
      <td><span class="badge">${l.action}</span></td>
      <td>${l.document_title || '—'}</td>
      <td class="hash-cell" title="${l.entry_hash}">${l.entry_hash.slice(0, 16)}...</td>
    </tr>
  `).join('');
}

document.getElementById('refresh-audit-btn').addEventListener('click', loadAuditLogs);

document.getElementById('verify-chain-btn').addEventListener('click', async () => {
  const banner = document.getElementById('chain-status');
  try {
    const res = await api('/api/audit/verify');
    banner.textContent = `✅ Hash Chain Verified: ${res.totalEntriesVerified} records intact (Tip: ${res.latestHash.slice(0, 16)}...)`;
    banner.classList.remove('hidden');
  } catch (err) {
    banner.textContent = `🚨 Tampering Alert: ${err.message}`;
    banner.classList.remove('hidden');
  }
});

// Check existing session on load
(async () => {
  try {
    const { user } = await api('/api/auth/me');
    enterDashboard(user);
  } catch {
    // Not logged in
  }
})();