// popup.js
let vault = [];
let masterPassword = '';
let refreshInterval = null;

const loginScreen = document.getElementById('login-screen');
const vaultScreen = document.getElementById('vault-screen');
const masterPwdInput = document.getElementById('master-password');
const confirmPwdInput = document.getElementById('confirm-password');
const setupMsg = document.getElementById('setup-msg');
const errorMsg = document.getElementById('error-msg');
const loginBtn = document.getElementById('login-btn');
const resetVaultBtn = document.getElementById('reset-vault-btn');
const resetArea = document.getElementById('reset-area');
const lockBtn = document.getElementById('lock-btn');
const addBtn = document.getElementById('add-account-btn');
const accountsList = document.getElementById('accounts-list');
const emptyMsg = document.getElementById('empty-message');
const exportBtn = document.getElementById('export-btn');
const importBtn = document.getElementById('import-btn');
const importFile = document.getElementById('import-file');

const addModal = document.getElementById('add-modal');
const addIssuer = document.getElementById('add-issuer');
const addAccountName = document.getElementById('add-account');
const addSecret = document.getElementById('add-secret');
const addUri = document.getElementById('add-uri');
const parseUriBtn = document.getElementById('parse-uri-btn');
const saveAccountBtn = document.getElementById('save-account-btn');
const cancelAddBtn = document.getElementById('cancel-add-btn');

async function loadEncryptedData() {
  const result = await chrome.storage.local.get('vault');
  return result.vault || null;
}

async function saveVaultToStorage() {
  if (!masterPassword) throw new Error('No master password');
  const encrypted = await encryptVault(vault, masterPassword);
  await chrome.storage.local.set({ vault: encrypted });
}

loginBtn.addEventListener('click', async () => {
  errorMsg.textContent = '';
  const pwd = masterPwdInput.value;
  if (!pwd) {
    errorMsg.textContent = 'Password required';
    return;
  }
  const existingData = await loadEncryptedData();
  const isNewUser = !existingData;

  if (isNewUser) {
    if (confirmPwdInput.style.display === 'none') {
      confirmPwdInput.style.display = 'block';
      setupMsg.style.display = 'block';
      return;
    }
    const confirmPwd = confirmPwdInput.value;
    if (pwd !== confirmPwd) {
      errorMsg.textContent = 'Passwords do not match';
      return;
    }
    vault = [];
    masterPassword = pwd;
    await saveVaultToStorage();
    showVaultScreen();
  } else {
    try {
      vault = await decryptVault(existingData, pwd);
      masterPassword = pwd;
      showVaultScreen();
    } catch (e) {
      errorMsg.textContent = 'Wrong password!';
    }
  }
});

function showVaultScreen() {
  loginScreen.style.display = 'none';
  vaultScreen.style.display = 'block';
  renderAccounts();
  startRefreshTimer();
  masterPwdInput.value = '';
  confirmPwdInput.value = '';
  confirmPwdInput.style.display = 'none';
  setupMsg.style.display = 'none';
}

lockBtn.addEventListener('click', lockVault);
function lockVault() {
  masterPassword = '';
  vault = [];
  clearInterval(refreshInterval);
  vaultScreen.style.display = 'none';
  loginScreen.style.display = 'block';
  errorMsg.textContent = '';
}

function startRefreshTimer() {
  clearInterval(refreshInterval);
  refreshInterval = setInterval(() => {
    updateAllCodes();
    document.querySelectorAll('.timer').forEach(el => {
      el.textContent = getSecondsRemaining() + 's';
    });
  }, 1000);
}

async function updateAllCodes() {
  for (const account of vault) {
    const codeEl = document.getElementById(`code-${account.id}`);
    if (codeEl) {
      try {
        codeEl.textContent = await generateTOTP(account.secret);
      } catch (e) {
        codeEl.textContent = 'ERROR';
      }
    }
  }
}

async function renderAccounts() {
  accountsList.innerHTML = '';
  if (vault.length === 0) {
    emptyMsg.style.display = 'block';
    return;
  }
  emptyMsg.style.display = 'none';
  for (const acc of vault) {
    const row = document.createElement('div');
    row.className = 'account-row';
    row.innerHTML = `
      <div class="account-info">
        <strong>${escapeHtml(acc.issuer || '')} ${escapeHtml(acc.account)}</strong>
        <div class="code" id="code-${acc.id}"></div>
        <span class="timer">${getSecondsRemaining()}s</span>
      </div>
      <div>
        <button class="copy-btn" data-id="${acc.id}">📋</button>
        <button class="delete-btn" data-id="${acc.id}">🗑️</button>
      </div>
    `;
    accountsList.appendChild(row);
  }
  await updateAllCodes();

  document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', async (e) => {
      const id = e.target.dataset.id;
      const account = vault.find(a => a.id === id);
      if (account) {
        const code = await generateTOTP(account.secret);
        await navigator.clipboard.writeText(code);
        const original = btn.textContent;
        btn.textContent = '✅';
        setTimeout(() => btn.textContent = original, 1000);
      }
    });
  });

  document.querySelectorAll('.delete-btn').forEach(btn => {
    btn.addEventListener('click', async (e) => {
      const id = e.target.dataset.id;
      vault = vault.filter(a => a.id !== id);
      await saveVaultToStorage();
      renderAccounts();
    });
  });
}

addBtn.addEventListener('click', () => {
  addModal.style.display = 'flex';
  clearAddForm();
});
cancelAddBtn.addEventListener('click', () => addModal.style.display = 'none');
window.addEventListener('click', (e) => {
  if (e.target === addModal) addModal.style.display = 'none';
});

function clearAddForm() {
  addIssuer.value = '';
  addAccountName.value = '';
  addSecret.value = '';
  addUri.value = '';
}

// -------------------- URI Parsing --------------------
parseUriBtn.addEventListener('click', async () => {
  const uri = addUri.value.trim();
  if (!uri) {
    alert('Please paste a URI');
    return;
  }

  // Migration URI (Google Authenticator export)
  if (uri.startsWith('otpauth-migration://offline?data=')) {
    await handleMigrationUri(uri);
    return;
  }

  // Standard otpauth://totp/ URI
  if (!uri.startsWith('otpauth://totp/')) {
    alert('Invalid URI. Only otpauth://totp/ or otpauth-migration:// are supported.');
    return;
  }
  try {
    const url = new URL(uri);
    const label = decodeURIComponent(url.pathname.substring(1));
    const params = url.searchParams;
    const secret = params.get('secret');
    const issuer = params.get('issuer') || '';
    addSecret.value = secret || '';
    if (label.includes(':')) {
      const [issuerPart, accountPart] = label.split(':');
      if (!addIssuer.value) addIssuer.value = issuerPart;
      addAccountName.value = accountPart;
    } else {
      addAccountName.value = label;
    }
    if (!addIssuer.value && issuer) addIssuer.value = issuer;
  } catch (e) {
    alert('Could not parse URI');
  }
});

async function handleMigrationUri(uri) {
  try {
    const url = new URL(uri);
    const dataParam = url.searchParams.get('data');
    if (!dataParam) throw new Error('No data parameter');

    // Decode base64 (handle URL-safe characters)
    let base64 = dataParam.replace(/-/g, '+').replace(/_/g, '/');
    // Pad if necessary
    while (base64.length % 4 !== 0) base64 += '=';
    const buffer = base64ToArrayBuffer(base64);
    const bytes = new Uint8Array(buffer);

    // Parse protobuf
    const accounts = parseMigrationPayload(bytes);
    if (accounts.length === 0) {
      alert('No OTP accounts found in migration data');
      return;
    }

    const confirmImport = confirm(`Found ${accounts.length} account(s) from Google Authenticator export. Import them all?`);
    if (!confirmImport) return;

    // Add all to vault
    for (const acc of accounts) {
      // Convert secret bytes to base32
      const secretBase32 = base32Encode(acc.secret);
      vault.push({
        id: crypto.randomUUID(),
        issuer: acc.issuer || '',
        account: acc.name || 'Unnamed',
        secret: secretBase32,
      });
    }
    await saveVaultToStorage();
    addModal.style.display = 'none';
    renderAccounts();
  } catch (e) {
    alert('Failed to parse migration data: ' + e.message);
  }
}

// Minimal protobuf parser for MigrationPayload
function parseMigrationPayload(bytes) {
  // MigrationPayload fields: 1 (otp_parameters, repeated, len-delimited)
  const accounts = [];
  let pos = 0;

  while (pos < bytes.length) {
    const { fieldNumber, wireType, newPos } = readTag(bytes, pos);
    pos = newPos;
    if (fieldNumber === 1 && wireType === 2) {
      // Read length-delimited submessage
      const { value: subBytes, newPos: newPos2 } = readLengthDelimited(bytes, pos);
      pos = newPos2;
      const account = parseOTPParameters(subBytes);
      if (account) accounts.push(account);
    } else {
      // Skip unknown field
      pos = skipField(bytes, pos, wireType);
    }
  }
  return accounts;
}

function parseOTPParameters(bytes) {
  let secret = null;
  let name = '';
  let issuer = '';
  // defaults: algorithm=SHA1(1), digits=6(1), type=TOTP(2) – we ignore for now
  let pos = 0;

  while (pos < bytes.length) {
    const { fieldNumber, wireType, newPos } = readTag(bytes, pos);
    pos = newPos;
    switch (fieldNumber) {
      case 1: // secret, bytes
        if (wireType === 2) {
          const { value: secretBytes, newPos: np } = readLengthDelimited(bytes, pos);
          secret = secretBytes;
          pos = np;
        } else {
          pos = skipField(bytes, pos, wireType);
        }
        break;
      case 2: // name, string
        if (wireType === 2) {
          const { value: nameBytes, newPos: np } = readLengthDelimited(bytes, pos);
          name = new TextDecoder().decode(nameBytes);
          pos = np;
        } else {
          pos = skipField(bytes, pos, wireType);
        }
        break;
      case 3: // issuer, string
        if (wireType === 2) {
          const { value: issuerBytes, newPos: np } = readLengthDelimited(bytes, pos);
          issuer = new TextDecoder().decode(issuerBytes);
          pos = np;
        } else {
          pos = skipField(bytes, pos, wireType);
        }
        break;
      // fields 4,5,6 are varint (algorithm, digits, type) – we ignore them
      default:
        pos = skipField(bytes, pos, wireType);
    }
  }
  if (!secret) return null;
  return { secret, name, issuer };
}

// Protobuf reader helpers
function readTag(bytes, pos) {
  const { value: varint, newPos } = readVarint(bytes, pos);
  const fieldNumber = varint >>> 3;
  const wireType = varint & 0x7;
  return { fieldNumber, wireType, newPos };
}

function readVarint(bytes, pos) {
  let result = 0;
  let shift = 0;
  while (true) {
    const byte = bytes[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result, newPos: pos };
}

function readLengthDelimited(bytes, pos) {
  const { value: length, newPos } = readVarint(bytes, pos);
  const end = newPos + length;
  const value = bytes.slice(newPos, end);
  return { value, newPos: end };
}

function skipField(bytes, pos, wireType) {
  switch (wireType) {
    case 0: // varint
      return readVarint(bytes, pos).newPos;
    case 2: // length-delimited
      const { value: len, newPos: np } = readVarint(bytes, pos);
      return np + len;
    // wire types 1 and 5 are fixed 64/32 bit, not used in our proto, skip
    case 1: return pos + 8;
    case 5: return pos + 4;
    default:
      throw new Error(`Unsupported wire type: ${wireType}`);
  }
}
// ------------------ End URI Parsing ------------------

saveAccountBtn.addEventListener('click', async () => {
  const secret = addSecret.value.trim().toUpperCase().replace(/\s/g, '');
  if (!secret) {
    alert('Secret is required');
    return;
  }
  try {
    base32Decode(secret);
  } catch {
    alert('Invalid base32 secret');
    return;
  }
  const account = {
    id: crypto.randomUUID(),
    issuer: addIssuer.value.trim(),
    account: addAccountName.value.trim() || 'Unnamed',
    secret: secret,
  };
  vault.push(account);
  await saveVaultToStorage();
  addModal.style.display = 'none';
  renderAccounts();
});

exportBtn.addEventListener('click', async () => {
  const encrypted = await chrome.storage.local.get('vault');
  if (!encrypted.vault) {
    alert('No data to export');
    return;
  }
  const exportObj = {
    version: 1,
    encrypted: true,
    data: encrypted.vault,
  };
  const blob = new Blob([JSON.stringify(exportObj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'totp-backup.json';
  a.click();
  URL.revokeObjectURL(url);
});

importBtn.addEventListener('click', () => importFile.click());
importFile.addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    const text = await file.text();
    const importObj = JSON.parse(text);
    if (!importObj.encrypted || !importObj.data) {
      alert('Invalid backup file');
      return;
    }
    await chrome.storage.local.set({ vault: importObj.data });
    alert('Backup imported. Please lock and unlock with your master password.');
    lockVault();
  } catch (err) {
    alert('Import failed: ' + err.message);
  }
  importFile.value = '';
});

resetVaultBtn.addEventListener('click', async () => {
  if (confirm('This will permanently delete all stored accounts. Are you sure?')) {
    await chrome.storage.local.remove('vault');
    alert('Vault cleared.');
    lockVault();
  }
});

(async function init() {
  const data = await loadEncryptedData();
  resetArea.style.display = data ? 'block' : 'none';
})();

function escapeHtml(text) {
  const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' };
  return text.replace(/[&<>"']/g, m => map[m]);
}