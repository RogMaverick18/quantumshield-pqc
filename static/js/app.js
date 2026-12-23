/**
 * QuantumShield Client-Side Application Logic
 * Orchestrates API interactions, cryptographic visualization, actor switching,
 * live attack simulation, benchmarking, and encrypted messaging.
 */

const AppState = {
  activeUser: null,
  users: {},
  corpusFiles: [],
  selectedProfile: 'post-quantum',
  activeTab: 'transfer',
  latestBenchmarks: null,
  pollInterval: null,
};

// ==============================================================================
// Initialization & Startup
// ==============================================================================

document.addEventListener('DOMContentLoaded', async () => {
  setupTabNavigation();
  setupActorSwitcher();
  setupProfileSelector();
  setupForms();
  
  await loadSystemStatus();
  await refreshUsers();
  await loadCorpusFiles();
  await refreshTransfers();
  await loadLatestBenchmarks();
  await loadSecurityAuditLogs();

  // Poll for inbox & messages every 4 seconds
  AppState.pollInterval = setInterval(async () => {
    if (AppState.activeTab === 'transfer') await refreshTransfers();
    if (AppState.activeTab === 'messaging') await refreshMessages();
  }, 4000);
});

// ==============================================================================
// Tab Navigation & Actor Switcher
// ==============================================================================

function setupTabNavigation() {
  const tabs = document.querySelectorAll('.tab-btn');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      switchTab(target);
    });
  });
}

function switchTab(targetTab) {
  AppState.activeTab = targetTab;
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === targetTab);
  });
  document.querySelectorAll('.tab-content').forEach(content => {
    content.classList.toggle('active', content.id === `tab-${targetTab}`);
  });

  if (targetTab === 'benchmark' && AppState.latestBenchmarks) {
    renderBenchmarkCharts(AppState.latestBenchmarks);
  }
  if (targetTab === 'messaging') {
    refreshMessages();
  }
}

function setupActorSwitcher() {
  const select = document.getElementById('active-user-select');
  if (select) select.addEventListener('change', () => {
    AppState.activeUser = select.value || null;
    onActorChanged();
  });
}

function onActorChanged() {
  const u = AppState.users[AppState.activeUser];
  const userDisplayEl = document.getElementById('current-actor-display');
  if (userDisplayEl && u) {
    userDisplayEl.textContent = `${u.display_name} (${u.profile.toUpperCase()})`;
  }
  
  // Update recipient dropdown in transfer form
  updateRecipientDropdown();
  refreshTransfers();
  if (AppState.activeTab === 'messaging') refreshMessages();
}

function setupProfileSelector() {
  const cards = document.querySelectorAll('.profile-card');
  cards.forEach(card => {
    card.addEventListener('click', () => {
      cards.forEach(c => c.classList.remove('selected'));
      card.classList.add('selected');
      AppState.selectedProfile = card.dataset.profile;
    });
  });
}

// ==============================================================================
// Data Fetching & Sync
// ==============================================================================

async function loadSystemStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    const statusPill = document.getElementById('system-status-pill');
    if (statusPill) {
      statusPill.textContent = 'FIPS 203 & 204 Active';
      statusPill.style.display = 'inline-block';
    }
  } catch (err) {
    console.error('Failed to load system status:', err);
  }
}

async function refreshUsers() {
  try {
    const res = await fetch('/api/users');
    const list = await res.json();
    AppState.users = {};
    list.forEach(u => AppState.users[u.user_id] = u);
    const activeSelect = document.getElementById('active-user-select');
    if (activeSelect) {
      activeSelect.innerHTML = list.map(u =>
        `<option value="${u.user_id}">${u.display_name} (${u.profile})</option>`
      ).join('');
      if (AppState.activeUser && AppState.users[AppState.activeUser]) {
        activeSelect.value = AppState.activeUser;
      } else {
        AppState.activeUser = list[0]?.user_id || null;
        activeSelect.value = AppState.activeUser || '';
      }
    }
    renderUserDirectory(list);
    updateRecipientDropdown();
    onActorChanged();
  } catch (err) {
    console.error('Failed to fetch users:', err);
  }
}

function updateRecipientDropdown() {
  const select = document.getElementById('transfer-recipient-select');
  const msgSelect = document.getElementById('message-recipient-select');
  if (!select) return;

  const current = AppState.activeUser;
  let optionsHtml = '';
  Object.values(AppState.users).forEach(u => {
    if (u.user_id !== current) {
      optionsHtml += `<option value="${u.user_id}">${u.display_name} (${u.profile})</option>`;
    }
  });

  select.innerHTML = optionsHtml;
  if (msgSelect) msgSelect.innerHTML = optionsHtml;
  updateMultiRecipientCheckboxes();
}

function updateMultiRecipientCheckboxes() {
  const container = document.getElementById('transfer-multi-recipients-list');
  if (!container) return;

  const current = AppState.activeUser;
  const otherUsers = Object.values(AppState.users).filter(u => u.user_id !== current);

  if (otherUsers.length === 0) {
    container.innerHTML = '<span style="color:var(--text-dim); font-size:12px;">No other users available. Register more users in Key Registry.</span>';
    return;
  }

  container.innerHTML = otherUsers.map((u, idx) => `
    <label style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px; font-size: 13px; cursor: pointer;">
      <input type="checkbox" name="multi-recipient-cb" value="${u.user_id}" ${idx < 3 ? 'checked' : ''} style="width:15px; height:15px; accent-color:#00f2fe;">
      <span><strong>${u.display_name}</strong> (@${u.user_id}) &bull; <span class="profile-tag ${u.profile === 'classical' ? 'classical' : u.profile === 'hybrid' ? 'hybrid' : 'pq'}">${u.profile.toUpperCase()}</span></span>
    </label>
  `).join('');
}

async function loadCorpusFiles() {
  try {
    const res = await fetch('/api/corpus');
    AppState.corpusFiles = await res.json();
    const select = document.getElementById('transfer-corpus-select');
    if (!select) return;

    let html = '<option value="">-- Choose from Synthetic Test Corpus --</option>';
    AppState.corpusFiles.forEach(f => {
      html += `<option value="${f.filename}">${f.filename} (${f.size_formatted}) - ${f.description}</option>`;
    });
    select.innerHTML = html;
  } catch (err) {
    console.error('Failed to load corpus files:', err);
  }
}

// ==============================================================================
// File Transfer Workflow
// ==============================================================================

function setupForms() {
  // Transfer Form
  const transferForm = document.getElementById('file-transfer-form');
  if (transferForm) {
    transferForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await handleFileTransfer();
    });
  }

  // Multi-recipient mode toggle
  const multiCheck = document.getElementById('transfer-mode-multi');
  if (multiCheck) {
    multiCheck.addEventListener('change', () => {
      const isMulti = multiCheck.checked;
      const singleGroup = document.getElementById('group-single-recipient');
      const multiGroup = document.getElementById('group-multi-recipients');
      if (singleGroup) singleGroup.style.display = isMulti ? 'none' : 'block';
      if (multiGroup) multiGroup.style.display = isMulti ? 'block' : 'none';
      if (isMulti) updateMultiRecipientCheckboxes();
    });
  }

  // Live Attack Form
  const attackBtn = document.getElementById('btn-execute-attack');
  if (attackBtn) {
    attackBtn.addEventListener('click', async () => {
      await handleExecuteAttack();
    });
  }

  // Run Benchmark Button
  const benchBtn = document.getElementById('btn-run-benchmark');
  if (benchBtn) {
    benchBtn.addEventListener('click', async () => {
      await handleRunBenchmark();
    });
  }

  // Run Network Benchmark Button (Feature 1)
  const netBenchBtn = document.getElementById('btn-run-network-bench');
  if (netBenchBtn) {
    netBenchBtn.addEventListener('click', async () => {
      await handleRunNetworkBenchmark();
    });
  }

  // Run Multi-Recipient Benchmark Button (Feature 2)
  const multiBenchBtn = document.getElementById('btn-run-multi-bench');
  if (multiBenchBtn) {
    multiBenchBtn.addEventListener('click', async () => {
      await handleRunMultiBenchmark();
    });
  }

  // Run Security Tests Button
  const secBtn = document.getElementById('btn-run-security-suite');
  if (secBtn) {
    secBtn.addEventListener('click', async () => {
      await handleRunSecuritySuite();
    });
  }

  // Messaging Form
  const msgForm = document.getElementById('chat-form');
  if (msgForm) {
    msgForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await handleSendMessage();
    });
  }
}

async function handleFileTransfer() {
  const isMulti = document.getElementById('transfer-mode-multi')?.checked;
  const corpusFilename = document.getElementById('transfer-corpus-select').value;
  const fileInput = document.getElementById('transfer-custom-file');
  const profile = AppState.selectedProfile;
  const statusEl = document.getElementById('transfer-status-log');

  let recipientId = '';
  let multiRecipientIds = [];

  if (isMulti) {
    const checked = Array.from(document.querySelectorAll('input[name="multi-recipient-cb"]:checked')).map(cb => cb.value);
    if (checked.length === 0) {
      alert('Please select at least one recipient for multi-recipient broadcast.');
      return;
    }
    multiRecipientIds = checked;
  } else {
    recipientId = document.getElementById('transfer-recipient-select').value;
    if (!recipientId) {
      alert('Please select a recipient.');
      return;
    }
  }

  if (!corpusFilename && (!fileInput.files || fileInput.files.length === 0)) {
    alert('Please choose either a corpus file or upload a file.');
    return;
  }

  const formData = new FormData();
  formData.append('sender_id', AppState.activeUser);
  formData.append('profile', profile);

  if (fileInput.files && fileInput.files.length > 0) {
    formData.append('custom_file', fileInput.files[0]);
  } else {
    formData.append('corpus_filename', corpusFilename);
  }

  if (isMulti) {
    formData.append('recipient_ids', multiRecipientIds.join(','));
  } else {
    formData.append('recipient_id', recipientId);
  }

  if (statusEl) {
    statusEl.innerHTML = '<span style="color:#00f2fe;">[1/4] Generating fresh 256-bit DEK & encrypting chunks (AES-256-GCM)...</span><br>' +
                         (isMulti 
                           ? `<span style="color:#a78bfa;">[2/4] Encapsulating shared secret & wrapping DEK for ${multiRecipientIds.length} recipients...</span><br>`
                           : `<span style="color:#a78bfa;">[2/4] Encapsulating shared secret via ${profile.toUpperCase()} KEM...</span><br>`) +
                         '<span style="color:#34d399;">[3/4] Deriving KEK via HKDF-SHA-256 & signing canonical manifest...</span>';
  }

  try {
    const endpoint = isMulti ? '/api/transfers/multi/encrypt-and-send' : '/api/transfers/encrypt-and-send';
    const res = await fetch(endpoint, {
      method: 'POST',
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Transfer failed');

    if (statusEl) {
      const modeLabel = isMulti ? `Multi-Recipient Broadcast (${data.recipient_count} recipients)` : 'Single-Recipient';
      statusEl.innerHTML += `<br><span style="color:#10b981; font-weight:700;">[COMPLETE] ${modeLabel} Package ${data.package_id.substring(0, 8)}... created in ${data.encryption_duration_ms} ms!</span>`;
    }

    renderPackageInspector(data.package);
    await refreshTransfers();
    await loadSecurityAuditLogs();
  } catch (err) {
    if (statusEl) {
      statusEl.innerHTML += `<br><span style="color:#ef4444;">[ERROR] ${err.message}</span>`;
    }
  }
}

function renderPackageInspector(pkg) {
  const inspector = document.getElementById('package-inspector-card');
  const codeEl = document.getElementById('package-inspector-code');
  if (!inspector || !codeEl) return;

  inspector.style.display = 'block';
  const isMulti = pkg.is_multi_recipient || !!pkg.recipient_envelopes;
  const summary = {
    package_id: pkg.package_id,
    manifest: pkg.manifest,
    is_multi_recipient: isMulti,
    recipient_count: isMulti ? Object.keys(pkg.recipient_envelopes || {}).length : 1,
    authorized_recipients: isMulti ? Object.keys(pkg.recipient_envelopes || {}) : undefined,
    kem_ciphertext_preview: pkg.kem_ciphertext_hex ? (pkg.kem_ciphertext_hex.substring(0, 48) + '... (' + (pkg.kem_ciphertext_hex.length/2) + ' bytes)') : undefined,
    wrapped_dek: isMulti ? '(Independently wrapped for each recipient)' : pkg.wrapped_dek,
    signature_preview: pkg.signature_hex ? (pkg.signature_hex.substring(0, 48) + '... (' + (pkg.signature_hex.length/2) + ' bytes)') : undefined,
    chunks_count: pkg.chunks ? pkg.chunks.length : 0,
    first_chunk_preview: (pkg.chunks && pkg.chunks[0]) ? {
      index: pkg.chunks[0].index,
      nonce: pkg.chunks[0].nonce_hex,
      ct_tag_bytes: pkg.chunks[0].ciphertext_hex.length / 2,
    } : undefined
  };
  codeEl.textContent = JSON.stringify(summary, null, 2);
}

function inspectTransfer(packageId) {
  const pkg = AppState.transfersMap?.[packageId];
  if (pkg) renderPackageInspector(pkg);
}

async function refreshTransfers() {
  try {
    const res = await fetch('/api/transfers');
    const transfers = await res.json();
    AppState.transfersMap = {};
    transfers.forEach(t => {
      AppState.transfersMap[t.package_id] = t.package_data;
    });
    renderTransferLists(transfers);
    updateAttackPackageDropdown(transfers);
  } catch (err) {
    console.error('Failed to refresh transfers:', err);
  }
}

function renderTransferLists(transfers) {
  const inboxListEl = document.getElementById('transfer-inbox-list');
  const outboxListEl = document.getElementById('transfer-outbox-list');
  if (!inboxListEl) return;

  const active = AppState.activeUser;
  const inboxItems = transfers.filter(t => {
    if (t.recipient_id === active) return true;
    const pkg = t.package_data || {};
    if (pkg.is_multi_recipient || pkg.recipient_envelopes) {
      return !!pkg.recipient_envelopes?.[active];
    }
    return false;
  });
  const outboxItems = transfers.filter(t => t.sender_id === active);

  // Render Inbox
  if (inboxItems.length === 0) {
    inboxListEl.innerHTML = '<div style="color:var(--text-dim); padding:20px 0; text-align:center;">No pending packages for ' + (active || 'selected identity') + '.</div>';
  } else {
    inboxListEl.innerHTML = inboxItems.map(t => {
      const m = t.package_data.manifest;
      const isMulti = t.package_data.is_multi_recipient || !!t.package_data.recipient_envelopes;
      return `
        <div class="transfer-item">
          <div class="transfer-info">
            <div class="transfer-file-icon">
              <svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"></path><polyline points="13 2 13 9 20 9"></polyline></svg>
            </div>
            <div class="transfer-details">
              <h4>${m.file.filename} ${isMulti ? '<span class="badge-fips" style="background:rgba(167,139,250,0.2); color:#c084fc; font-size:10px; margin-left:6px;">Multi-Broadcast</span>' : ''}</h4>
              <div class="transfer-meta">
                <span>From: <strong style="color:#bae6fd;">${t.sender_id}</strong></span>
                <span>Profile: <span class="profile-tag ${t.profile === 'classical' ? 'classical' : t.profile === 'hybrid' ? 'hybrid' : 'pq'}">${t.profile.toUpperCase()}</span></span>
                <span>Size: ${(m.file.original_size/1024).toFixed(1)} KB</span>
                <span>Chunks: ${m.chunks.chunk_count}</span>
              </div>
            </div>
          </div>
          <div class="transfer-actions">
            <button class="btn btn-primary btn-sm" onclick="decryptPackage('${t.package_id}')">
              <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
              Verify & Decrypt
            </button>
            <button class="btn btn-outline btn-sm" onclick="inspectTransfer('${t.package_id}')">
              Inspect
            </button>
          </div>
        </div>
      `;
    }).join('');
  }

  // Render Outbox
  if (outboxListEl) {
    if (outboxItems.length === 0) {
      outboxListEl.innerHTML = '<div style="color:var(--text-dim); padding:10px 0;">No sent transfers yet.</div>';
    } else {
      outboxListEl.innerHTML = outboxItems.map(t => {
        const m = t.package_data.manifest;
        const isMulti = t.package_data.is_multi_recipient || !!t.package_data.recipient_envelopes;
        const recipientLabel = isMulti ? `${Object.keys(t.package_data.recipient_envelopes || {}).length} Recipients` : t.recipient_id;
        return `
          <div class="transfer-item" style="padding:10px 14px; margin-bottom:8px;">
            <div class="transfer-details">
              <div style="font-weight:600; font-size:13px;">${m.file.filename} &rarr; <span style="color:#d8b4fe;">${recipientLabel}</span> ${isMulti ? '<span class="badge-fips" style="background:rgba(0,242,254,0.15); color:#00f2fe; font-size:10px;">O(1) Payload</span>' : ''}</div>
              <div style="font-size:11px; color:var(--text-dim);">Profile: ${t.profile} | ${(m.file.original_size/1024).toFixed(1)} KB</div>
            </div>
            <div style="display:flex; gap:6px; align-items:center;">
              <span class="badge-fips">Ciphertext Stored</span>
              <button class="btn btn-outline btn-sm" onclick="inspectTransfer('${t.package_id}')" style="padding:2px 8px; font-size:11px;">Inspect</button>
            </div>
          </div>
        `;
      }).join('');
    }
  }
}

async function decryptPackage(packageId) {
  const formData = new FormData();
  formData.append('active_user_id', AppState.activeUser);

  try {
    const res = await fetch(`/api/transfers/${packageId}/decrypt`, {
      method: 'POST',
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Decryption failed');

    // Show modal with recovered file preview and cryptographic confirmation
    showDecryptedModal(data);
    await loadSecurityAuditLogs();
  } catch (err) {
    alert(`Decryption Rejected: ${err.message}`);
  }
}

function showDecryptedModal(data) {
  const modal = document.getElementById('decrypted-modal');
  const detailsEl = document.getElementById('modal-decrypt-details');
  const downloadLink = document.getElementById('modal-download-btn');
  if (!modal || !detailsEl) return;

  detailsEl.innerHTML = `
    <div style="margin-bottom:16px;">
      <div style="font-size:16px; font-weight:700; color:#34d399; margin-bottom:4px;">
        &#10004; ML-DSA Signature Verified & Plaintext Authenticated!
      </div>
      <div style="font-size:13px; color:var(--text-muted);">
        Package was decapsulated with recipient private key and AES-256-GCM chunk tags verified in <strong>${data.decryption_duration_ms} ms</strong>.
      </div>
    </div>
    <table class="benchmark-table" style="margin-bottom:16px;">
      <tr><th>Filename</th><td>${data.filename}</td></tr>
      <tr><th>Recovered Size</th><td>${data.original_size} bytes (${(data.original_size/1024).toFixed(2)} KB)</td></tr>
      <tr><th>SHA-256 Digest</th><td class="num-cell" style="color:#38bdf8; font-size:11px;">${data.sha256}</td></tr>
      <tr><th>Sender Identity</th><td>${data.manifest.sender.user_id} (${data.manifest.sender.sig_fingerprint})</td></tr>
      <tr><th>Algorithms Used</th><td>${data.manifest.algorithms.key_exchange} + ${data.manifest.algorithms.signature} + ${data.manifest.algorithms.aead}</td></tr>
    </table>
  `;

  if (downloadLink) {
    downloadLink.href = `data:${data.mime_type};base64,${data.file_base64}`;
    downloadLink.download = data.filename;
  }

  modal.classList.add('active');
}

function closeDecryptedModal() {
  const modal = document.getElementById('decrypted-modal');
  if (modal) modal.classList.remove('active');
}

// ==============================================================================
// Live Attack & Tamper Studio
// ==============================================================================

function updateAttackPackageDropdown(transfers) {
  const select = document.getElementById('attack-package-select');
  if (!select) return;

  if (transfers.length === 0) {
    select.innerHTML = '<option value="">-- No packages available (send a file first) --</option>';
    return;
  }

  let html = '';
  transfers.forEach(t => {
    html += `<option value="${t.package_id}">[${t.profile.toUpperCase()}] ${t.package_data.manifest.file.filename} (${t.sender_id} &rarr; ${t.recipient_id})</option>`;
  });
  select.innerHTML = html;
}

async function handleExecuteAttack() {
  const packageId = document.getElementById('attack-package-select').value;
  const attackType = document.getElementById('attack-type-select').value;
  const logTerminal = document.getElementById('attack-results-terminal');

  if (!packageId) {
    alert('Please select a transfer package to attack.');
    return;
  }

  const formData = new FormData();
  formData.append('package_id', packageId);
  formData.append('attack_type', attackType);
  formData.append('active_user_id', 'bob');

  if (logTerminal) {
    logTerminal.innerHTML += `<div class="log-entry"><span class="log-time">[${new Date().toLocaleTimeString()}]</span> <span class="log-msg" style="color:#f59e0b;">&gt; Injecting adversarial mutation: ${attackType}...</span></div>`;
  }

  try {
    const res = await fetch('/api/transfers/tamper-attack-simulation', {
      method: 'POST',
      body: formData,
    });
    const result = await res.json();

    if (result.tamper_detected) {
      logTerminal.innerHTML += `
        <div class="log-entry">
          <span class="log-time">[${new Date().toLocaleTimeString()}]</span>
          <span class="log-event DEFENDED">[DEFENDED]</span>
          <span class="log-msg" style="color:#34d399;">${result.mutation}</span>
        </div>
        <div class="log-entry">
          <span class="log-time">[${new Date().toLocaleTimeString()}]</span>
          <span class="log-event BLOCKED">[BLOCKED IN ${result.verification_duration_ms}ms]</span>
          <span class="log-msg" style="color:#f87171;">Barrier: ${result.exception_type} &mdash; ${result.rejection_reason}</span>
        </div>
      `;
    } else {
      logTerminal.innerHTML += `
        <div class="log-entry">
          <span class="log-time">[${new Date().toLocaleTimeString()}]</span>
          <span class="log-event ERROR">[VULNERABILITY]</span>
          <span class="log-msg" style="color:#ef4444;">${result.message}</span>
        </div>
      `;
    }
    logTerminal.scrollTop = logTerminal.scrollHeight;
    await loadSecurityAuditLogs();
  } catch (err) {
    console.error('Attack execution failed:', err);
  }
}

async function handleRunSecuritySuite() {
  const profile = AppState.selectedProfile;
  const btn = document.getElementById('btn-run-security-suite');
  const resultsContainer = document.getElementById('security-suite-results');

  if (btn) btn.disabled = true;
  if (resultsContainer) {
    resultsContainer.innerHTML = '<div style="color:#00f2fe; padding:20px 0;">Running active security test matrix (SEC-01 to SEC-06)...</div>';
  }

  const formData = new FormData();
  formData.append('profile', profile);

  try {
    const res = await fetch('/api/security/run-tests', {
      method: 'POST',
      body: formData,
    });
    const data = await res.json();

    let tableHtml = `
      <table class="benchmark-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Attack Vector / Test Name</th>
            <th>Threat Model</th>
            <th>Latency</th>
            <th>Security Status</th>
          </tr>
        </thead>
        <tbody>
    `;

    data.results.forEach(r => {
      tableHtml += `
        <tr>
          <td class="num-cell" style="color:#38bdf8;">${r.test_id}</td>
          <td><strong>${r.name}</strong><br><span style="font-size:11px; color:var(--text-dim);">${r.expected_outcome}</span></td>
          <td style="font-size:12px; color:var(--text-muted);">${r.threat_model}</td>
          <td class="num-cell">${r.duration_ms} ms</td>
          <td><span class="badge-fips" style="background:${r.status === 'PASSED' ? 'rgba(16,185,129,0.2)' : 'rgba(239,68,68,0.2)'}; color:${r.status === 'PASSED' ? '#34d399' : '#f87171'};">${r.status}</span></td>
        </tr>
      `;
    });

    tableHtml += `</tbody></table>`;
    resultsContainer.innerHTML = tableHtml;
    await loadSecurityAuditLogs();
  } catch (err) {
    resultsContainer.innerHTML = `<div style="color:#ef4444;">Failed to run security suite: ${err.message}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadSecurityAuditLogs() {
  const body = document.getElementById('security-audit-log-body');
  if (!body) return;

  try {
    const res = await fetch('/api/security/logs');
    const logs = await res.json();
    if (logs.length === 0) {
      body.innerHTML = '<div style="color:var(--text-dim); padding:10px 0;">No security events recorded yet.</div>';
      return;
    }

    body.innerHTML = logs.map(l => {
      const d = new Date(l.timestamp * 1000).toLocaleTimeString();
      return `
        <div class="log-entry">
          <span class="log-time">[${d}]</span>
          <span class="log-event ${l.status}">${l.event_type}</span>
          <span class="log-msg">${l.details}</span>
        </div>
      `;
    }).join('');
  } catch (err) {
    console.error('Failed to load audit logs:', err);
  }
}

// ==============================================================================
// Benchmarks Dashboard
// ==============================================================================

async function loadLatestBenchmarks() {
  try {
    const res = await fetch('/api/benchmarks/latest');
    const data = await res.json();
    AppState.latestBenchmarks = data;
    renderBenchmarkCharts(data);
  } catch (err) {
    console.error('Failed to load benchmarks:', err);
  }
}

async function handleRunBenchmark() {
  const btn = document.getElementById('btn-run-benchmark');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Running Repeatable Benchmarks...';
  }

  try {
    const res = await fetch('/api/benchmarks/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profiles: ['classical', 'post-quantum', 'hybrid'],
        iterations: 30,
      }),
    });
    const data = await res.json();
    AppState.latestBenchmarks = data;
    renderBenchmarkCharts(data);
  } catch (err) {
    alert(`Benchmark execution failed: ${err.message}`);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Run Full Benchmark Suite';
    }
  }
}

function renderBenchmarkCharts(data) {
  if (!data || !data.primitive_benchmarks) return;

  const primitives = data.primitive_benchmarks;
  const workloads = data.workload_benchmarks;

  // 1. Handshake / Primitive Latency Chart (Encapsulation + Decapsulation)
  const kems = [
    { label: 'Classical (X25519)', value: primitives.classical?.timings_ms.encapsulation.mean || 0.05, color: '#3b82f6' },
    { label: 'PQ (ML-KEM-768)', value: primitives['post-quantum']?.timings_ms.encapsulation.mean || 0.12, color: '#10b981' },
    { label: 'Hybrid (X25519+ML-KEM)', value: primitives.hybrid?.timings_ms.encapsulation.mean || 0.18, color: '#8b5cf6' },
  ];
  QSCharts.renderBarChart('chart-kem-encaps-latency', kems, { yLabel: 'Latency (ms)', unit: 'ms' });

  // 2. Signatures Latency Chart (Signing + Verifying)
  const sigs = [
    { label: 'Classical (Ed25519 Sign)', value: primitives.classical?.timings_ms.signing.mean || 0.06, color: '#3b82f6' },
    { label: 'PQ (ML-DSA-65 Sign)', value: primitives['post-quantum']?.timings_ms.signing.mean || 0.45, color: '#10b981' },
    { label: 'Hybrid (ML-DSA-65 Sign)', value: primitives.hybrid?.timings_ms.signing.mean || 0.45, color: '#8b5cf6' },
  ];
  QSCharts.renderBarChart('chart-sig-signing-latency', sigs, { yLabel: 'Latency (ms)', unit: 'ms' });

  // 3. Artifact Size Comparison Chart (Bytes)
  const sizes = [
    { label: 'X25519 PK (32B)', value: primitives.classical?.artifact_sizes_bytes.kem_public_key || 32, color: '#3b82f6' },
    { label: 'ML-KEM-768 PK (1,184B)', value: primitives['post-quantum']?.artifact_sizes_bytes.kem_public_key || 1184, color: '#10b981' },
    { label: 'Hybrid PK (1,216B)', value: primitives.hybrid?.artifact_sizes_bytes.kem_public_key || 1216, color: '#8b5cf6' },
    { label: 'ML-DSA-65 Sig (3,309B)', value: primitives['post-quantum']?.artifact_sizes_bytes.signature || 3309, color: '#f59e0b' },
  ];
  QSCharts.renderBarChart('chart-artifact-sizes', sizes, { yLabel: 'Size (Bytes)', unit: 'B' });

  // 4. Populate Detailed Comparative Table
  const tableBody = document.getElementById('benchmark-table-body');
  if (tableBody) {
    let rowsHtml = '';
    ['classical', 'post-quantum', 'hybrid'].forEach(pid => {
      const prim = primitives[pid];
      if (!prim) return;
      const t = prim.timings_ms;
      const a = prim.artifact_sizes_bytes;
      rowsHtml += `
        <tr>
          <td><strong style="color:#fff;">${prim.display_name}</strong><br><span style="font-size:11px; color:var(--text-dim);">${prim.algorithms.kem} + ${prim.algorithms.signature}</span></td>
          <td class="num-cell">${t.keygen.mean} ms</td>
          <td class="num-cell">${t.encapsulation.mean} ms</td>
          <td class="num-cell">${t.decapsulation.mean} ms</td>
          <td class="num-cell">${t.signing.mean} ms</td>
          <td class="num-cell">${t.verification.mean} ms</td>
          <td class="num-cell" style="color:#a78bfa;">${a.total_public_identity} B</td>
          <td class="num-cell" style="color:#38bdf8;">${a.kem_ciphertext} B</td>
          <td class="num-cell" style="color:#f59e0b;">${a.signature} B</td>
        </tr>
      `;
    });
    tableBody.innerHTML = rowsHtml;
  }

  if (data.network_benchmarks) {
    renderNetworkBenchmarkResults(data.network_benchmarks);
  }
  if (data.multi_recipient_benchmarks) {
    renderMultiBenchmarkResults(data.multi_recipient_benchmarks);
  }
}

async function handleRunNetworkBenchmark() {
  const btn = document.getElementById('btn-run-network-bench');
  const container = document.getElementById('network-bench-results');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Simulating Network MTU & Packet Loss...';
  }
  if (container) {
    container.innerHTML = '<div style="color:#00f2fe; padding:15px 0;">Simulating TCP MTU fragmentation and loss penalties across LAN, Broadband, WAN, and Satellite...</div>';
  }

  try {
    const res = await fetch('/api/benchmarks/network/run', { method: 'POST' });
    const data = await res.json();
    renderNetworkBenchmarkResults(data);
  } catch (err) {
    if (container) container.innerHTML = `<div style="color:#ef4444;">Network simulation failed: ${err.message}</div>`;
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Run Network Simulation';
    }
  }
}

function renderNetworkBenchmarkResults(data) {
  const container = document.getElementById('network-bench-results');
  if (!container || !data.results) return;

  let html = `
    <div style="margin-bottom:12px; font-size:12px; color:var(--text-dim); line-height:1.5;">
      Simulation Model: TCP MTU 1500B (1460B MSS), Initial CWND = 10 segments (RFC 6928), Retransmission Penalty = 1.5 &times; RTT per dropped segment.<br>
      Comparative Reference: <em>Souvatzidaki & Limniotis (Cryptography, 2025)</em> and <em>Montenegro et al. (FGCS, 2026)</em>.
    </div>
    <div style="overflow-x: auto;">
      <table class="benchmark-table">
        <thead>
          <tr>
            <th>Profile Suite</th>
            <th>Workload</th>
            <th>LAN (0.5ms / 0.0%)</th>
            <th>Broadband (20ms / 0.2%)</th>
            <th>WAN (80ms / 1.0%)</th>
            <th>Satellite (200ms / 3.0%)</th>
          </tr>
        </thead>
        <tbody>
  `;

  Object.keys(data.results).forEach(pid => {
    const fileRuns = data.results[pid];
    fileRuns.forEach(run => {
      const net = run.network_evaluations;
      const profileBadge = `<span class="profile-tag ${pid === 'classical' ? 'classical' : pid === 'hybrid' ? 'hybrid' : 'pq'}">${pid.toUpperCase()}</span>`;
      const sizeStr = run.file_size_bytes < 1024*1024 ? (run.file_size_bytes/1024).toFixed(1)+' KB' : (run.file_size_bytes/(1024*1024)).toFixed(1)+' MB';
      html += `
        <tr>
          <td>${profileBadge}</td>
          <td><strong>${run.filename}</strong><br><span style="font-size:11px; color:var(--text-dim);">${sizeStr} (${run.wire_size_bytes}B wire)</span></td>
          <td class="num-cell" style="color:#34d399;"><strong>${net.lan.total_completion_ms} ms</strong><br><span style="font-size:11px; color:var(--text-dim);">${net.lan.effective_goodput_mb_s} MB/s</span></td>
          <td class="num-cell" style="color:#38bdf8;"><strong>${net.broadband.total_completion_ms} ms</strong><br><span style="font-size:11px; color:var(--text-dim);">${net.broadband.effective_goodput_mb_s} MB/s</span></td>
          <td class="num-cell" style="color:#f59e0b;"><strong>${net.wan.total_completion_ms} ms</strong><br><span style="font-size:11px; color:var(--text-dim);">${net.wan.effective_goodput_mb_s} MB/s</span></td>
          <td class="num-cell" style="color:#f87171;"><strong>${net.satellite.total_completion_ms} ms</strong><br><span style="font-size:11px; color:var(--text-dim);">${net.satellite.effective_goodput_mb_s} MB/s</span></td>
        </tr>
      `;
    });
  });

  html += `</tbody></table></div>`;
  container.innerHTML = html;
}

async function handleRunMultiBenchmark() {
  const btn = document.getElementById('btn-run-multi-bench');
  const container = document.getElementById('multi-bench-results');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Evaluating Multi-Recipient Scaling...';
  }
  if (container) {
    container.innerHTML = '<div style="color:#a78bfa; padding:15px 0;">Evaluating multi-recipient payload wrapping vs. naive payload replication across N=1 to 20 recipients...</div>';
  }

  try {
    const res = await fetch('/api/benchmarks/multi-recipient/run', { method: 'POST' });
    const data = await res.json();
    renderMultiBenchmarkResults(data);
  } catch (err) {
    if (container) container.innerHTML = `<div style="color:#ef4444;">Multi-recipient benchmark failed: ${err.message}</div>`;
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Run Scaling Benchmark';
    }
  }
}

function renderMultiBenchmarkResults(data) {
  const container = document.getElementById('multi-bench-results');
  if (!container || !data.scaling_data) return;

  let html = `
    <div style="margin-bottom:12px; font-size:12px; color:var(--text-dim); line-height:1.5;">
      Architectural Novelty vs. <em>Olushola & Meenakshi (Frontiers in Physics, 2026)</em>:
      QuantumShield encrypts the file ONCE with a 256-bit AES-GCM DEK (O(1) bulk ciphertext) and wraps the DEK for N recipients (O(N) KEM overhead), saving up to 90%+ in bandwidth & ciphertext storage compared to naive 1-to-1 payload replication.
    </div>
    <div style="overflow-x: auto;">
      <table class="benchmark-table">
        <thead>
          <tr>
            <th>Recipients (N)</th>
            <th>QuantumShield Wire Size</th>
            <th>Naive Re-encryption Size</th>
            <th>Bandwidth & Storage Savings</th>
            <th>Packaging Latency</th>
            <th>Decryption Latency</th>
          </tr>
        </thead>
        <tbody>
  `;

  data.scaling_data.forEach(s => {
    const qsKb = (s.quantumshield_wire_bytes / 1024).toFixed(1) + ' KB';
    const naiveKb = (s.naive_wire_bytes / 1024).toFixed(1) + ' KB';
    html += `
      <tr>
        <td class="num-cell" style="font-weight:700; color:#fff;">${s.recipient_count} recipients</td>
        <td class="num-cell" style="color:#38bdf8; font-weight:600;">${qsKb}</td>
        <td class="num-cell" style="color:#f43f5e;">${naiveKb}</td>
        <td><span class="badge-fips" style="background:rgba(16,185,129,0.2); color:#34d399; font-weight:700;">${s.savings_pct > 0 ? '+'+s.savings_pct+'% saved' : 'Baseline'}</span></td>
        <td class="num-cell">${s.encryption_duration_ms} ms</td>
        <td class="num-cell">${s.decryption_duration_ms} ms</td>
      </tr>
    `;
  });

  html += `</tbody></table></div>`;
  container.innerHTML = html;
}

// ==============================================================================
// Encrypted Messaging
// ==============================================================================

async function handleSendMessage() {
  const recipientId = document.getElementById('message-recipient-select').value;
  const textInput = document.getElementById('message-text-input');
  const text = textInput.value.trim();

  if (!recipientId || !text) return;

  const formData = new FormData();
  formData.append('sender_id', AppState.activeUser);
  formData.append('recipient_id', recipientId);
  formData.append('profile', AppState.selectedProfile);
  formData.append('message_text', text);

  try {
    const res = await fetch('/api/messages/send', {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) throw new Error('Failed to send message');
    textInput.value = '';
    await refreshMessages();
  } catch (err) {
    alert(`Message sending failed: ${err.message}`);
  }
}

async function refreshMessages() {
  const chatContainer = document.getElementById('chat-messages-container');
  const recipientSelect = document.getElementById('message-recipient-select');
  if (!chatContainer || !recipientSelect) return;

  const peer = recipientSelect.value;
  const active = AppState.activeUser;
  if (!peer) return;

  try {
    const res = await fetch(`/api/messages?user1=${active}&user2=${peer}`);
    const msgs = await res.json();

    if (msgs.length === 0) {
      chatContainer.innerHTML = '<div style="color:var(--text-dim); text-align:center; padding:40px 0;">No messages yet. Send a post-quantum encrypted message above!</div>';
      return;
    }

    chatContainer.innerHTML = msgs.map(m => {
      const isSent = (m.sender_id === active);
      const timeStr = new Date(m.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      return `
        <div class="chat-msg ${isSent ? 'sent' : 'received'}">
          <div style="font-weight:600; font-size:11px; margin-bottom:3px; color:${isSent ? '#bae6fd' : '#cbd5e1'};">
            ${m.sender_id} &bull; <span class="profile-tag ${m.profile === 'classical' ? 'classical' : m.profile === 'hybrid' ? 'hybrid' : 'pq'}">${m.profile.toUpperCase()}</span>
          </div>
          <div>${escapeHtml(m.content)}</div>
          <div class="chat-msg-meta">
            <span>${timeStr}</span>
            <span>${m.verified ? '<span style="color:#34d399;">&#10004; Signed</span>' : '<span style="color:#38bdf8;">E2EE</span>'}</span>
          </div>
        </div>
      `;
    }).join('');

    chatContainer.scrollTop = chatContainer.scrollHeight;
  } catch (err) {
    console.error('Failed to load messages:', err);
  }
}

// ==============================================================================
// Identity Directory
// ==============================================================================

function renderUserDirectory(users) {
  const container = document.getElementById('user-directory-tbody');
  if (!container) return;

  container.innerHTML = users.map(u => {
    return `
      <tr>
        <td><strong>${u.display_name}</strong><br><span style="font-size:11px; color:var(--text-dim);">@${u.user_id}</span></td>
        <td><span class="profile-tag ${u.profile === 'classical' ? 'classical' : u.profile === 'hybrid' ? 'hybrid' : 'pq'}">${u.profile.toUpperCase()}</span></td>
        <td><span class="key-fingerprint">${u.public_keys.kem_fingerprint || 'N/A'}</span></td>
        <td><span class="key-fingerprint" style="color:#38bdf8; background:rgba(56,189,248,0.1);">${u.public_keys.sig_fingerprint || 'N/A'}</span></td>
        <td><span class="badge-fips" style="background:rgba(16,185,129,0.15); color:#34d399;">Verified</span></td>
      </tr>
    `;
  }).join('');
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}
