/**
 * StegoLab v4.0 PRO — Frontend Application, Security & Animation Engine
 * 100% CSP-compliant (script-src 'self', zero inline handlers, XSS-hardened).
 */

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024; // 32 MB limit (mirrors app.py)
const MAX_IMAGE_PIXELS = 8_000_000;      // 8 MP limit (mirrors stego_engine.py)
const MAX_MESSAGE_BYTES = 256 * 1024;    // 256 KB limit (mirrors app.py)
const ALLOWED_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/bmp',
  'image/webp',
]);

const state = {
  activeTab: 'dashboard',
  labMode: 'single',
  theme: 'dark',
  encodeFile: null,
  decodeFile: null,
  bitplaneFile: null,
  attackFile: null,
  benchFile: null,
  lastStegoFile: null,
  lastStegoMode: 'lsb',
  lastStegoKey: '',
  lastEncodeMessage: '',
  lastDecodedText: '',
  lastModifiedPixels: 0,
  lastModifiedPct: 0,
  maxCapacity: 0,
  lsbCapacity: 0,
  robustCapacity: 0,
  benchRobustCapacity: null,
  benchIsUniform: false,
  isUniformColor: false,
  imageWidth: 0,
  imageHeight: 0,
  lastCapacityError: '',
  cryptoOverheadBytes: 49,
  showingHeatmap: false,
  animStage: 1,
  animTrace: null,
  animTimer: null,
  animPlaying: false,
  suiteRunning: false,
  suiteAbortController: null,
  suiteResults: [],
  bitplanePlanes: [],
  bitplaneChannel: 'luma',
  objectUrls: {
    stego: null,
    heatmap: null,
    attacked: null,
    benchLsb: null,
    benchRobust: null,
  },
};

const BITPLANE_META = [
  {
    label: 'Bit 0 (LSB)',
    tag: 'Lapisan Stego / Noise',
    desc: 'Least Significant Bit (2^0). Menyimpan detail acak dan menjadi tempat penyisipan bit pesan mode PRNG-LSB.',
  },
  {
    label: 'Bit 1',
    tag: 'Detail Sub-Visual',
    desc: 'Bit ke-2 terendah (2^1). Berisi derau sensor kamera halus dan dithering yang nyaris tak terlihat.',
  },
  {
    label: 'Bit 2',
    tag: 'Tekstur Mikro',
    desc: 'Bitplane 2 (2^2). Menangkap tekstur permukaan berfrekuensi tinggi.',
  },
  {
    label: 'Bit 3',
    tag: 'Gradasi Halus',
    desc: 'Bitplane 3 (2^3). Transisi warna dan gradasi tonal tingkat menengah.',
  },
  {
    label: 'Bit 4',
    tag: 'Bayangan Menengah',
    desc: 'Bitplane 4 (2^4). Mulai memperlihatkan bayangan wilayah dan batas objek.',
  },
  {
    label: 'Bit 5',
    tag: 'Bentuk Utama',
    desc: 'Bitplane 5 (2^5). Bentuk geometris dominan dan wilayah pencahayaan.',
  },
  {
    label: 'Bit 6',
    tag: 'Tepi Objek Primer',
    desc: 'Bitplane 6 (2^6). Kontur tepi berkontras tinggi dan siluet objek.',
  },
  {
    label: 'Bit 7 (MSB)',
    tag: 'Struktur Utama Gambar',
    desc: 'Most Significant Bit (2^7). Membawa >50% energi sinyal dan struktur visual utama gambar.',
  },
];

// ---------------------------------------------------------------------------
//  Security, Formatting & Inline Alert Helpers
// ---------------------------------------------------------------------------
function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function refreshIcons() {
  if (typeof window !== 'undefined' && window.lucide && typeof window.lucide.createIcons === 'function') {
    window.lucide.createIcons();
  }
}

// ---------------------------------------------------------------------------
//  Light / Dark Theme
// ---------------------------------------------------------------------------
const THEME_STORAGE_KEY = 'stegolab-theme';

function applyTheme(theme) {
  const next = theme === 'light' ? 'light' : 'dark';
  state.theme = next;

  const root = typeof document !== 'undefined' ? document.documentElement : null;
  if (root) {
    root.classList.toggle('dark', next === 'dark');
    root.classList.toggle('light', next === 'light');
  }

  const sun = document.getElementById('theme-icon-sun');
  const moon = document.getElementById('theme-icon-moon');
  if (sun) sun.classList.toggle('hidden', next === 'light');
  if (moon) moon.classList.toggle('hidden', next === 'dark');

  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch (err) {
    /* localStorage can be unavailable (private mode); theme still applies for this session */
  }
}

function toggleTheme() {
  applyTheme(state.theme === 'light' ? 'dark' : 'light');
}

function loadThemePreference() {
  let saved = null;
  try {
    saved = window.localStorage.getItem(THEME_STORAGE_KEY);
  } catch (err) {
    saved = null;
  }
  applyTheme(saved === 'light' ? 'light' : 'dark');
}

function setInlineAlert(boxId, level, title, message, action = null) {
  const box = document.getElementById(boxId);
  if (!box) return;
  if (!message) {
    box.className = 'hidden rounded-xl p-3 text-xs font-mono border space-y-1';
    box.innerHTML = '';
    return;
  }

  const palette = {
    error: 'border-rose-500/50 bg-rose-950/50 text-rose-200',
    warning: 'border-amber-500/50 bg-amber-950/40 text-amber-200',
    info: 'border-cyan-500/40 bg-cyan-950/35 text-cyan-200',
  };
  const titleColor = {
    error: 'text-rose-300',
    warning: 'text-amber-300',
    info: 'text-cyan-300',
  };

  const cls = palette[level] || palette.warning;
  const tCls = titleColor[level] || titleColor.warning;
  box.className = `rounded-xl p-3 text-xs font-mono border space-y-1.5 ${cls}`;
  box.innerHTML = `
    <p class="font-bold ${tCls}">${escapeHtml(title)}</p>
    <p class="leading-relaxed opacity-95">${escapeHtml(message)}</p>
  `;

  if (action && typeof action.onClick === 'function' && action.label) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'mt-1.5 inline-flex items-center px-3 py-1.5 rounded-lg text-[11px] font-mono font-bold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-400/50 transition-colors cursor-pointer';
    btn.textContent = String(action.label);
    btn.addEventListener('click', () => {
      action.onClick(btn);
    });
    box.appendChild(btn);
  }
}

function clearInlineAlert(boxId) {
  setInlineAlert(boxId, 'info', '', '');
}

async function downscaleImageFileToSafeLimit(file, maxPixels = 7_500_000) {
  if (!file || typeof document === 'undefined' || typeof Image === 'undefined') {
    throw new Error('Browser tidak mendukung fitur perkecil gambar otomatis.');
  }
  const objUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Gagal memuat gambar untuk diperkecil.'));
      el.src = objUrl;
    });
    const origW = img.naturalWidth || img.width;
    const origH = img.naturalHeight || img.height;
    const totalPx = origW * origH;
    if (!totalPx || totalPx <= MAX_IMAGE_PIXELS) {
      return file;
    }
    const scale = Math.sqrt(maxPixels / totalPx);
    const targetW = Math.max(64, Math.floor(origW * scale));
    const targetH = Math.max(64, Math.floor(origH * scale));
    const canvas = document.createElement('canvas');
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      throw new Error('Konteks canvas 2D tidak tersedia di browser.');
    }
    ctx.drawImage(img, 0, 0, targetW, targetH);

    const toBlobAsync = (mime, quality) => new Promise((resolve) => {
      canvas.toBlob((blob) => resolve(blob), mime, quality);
    });

    const baseName = String(file.name || 'cover').replace(/\.[^.]+$/, '');
    let blob = await toBlobAsync('image/png');
    let outName = `${baseName}_scaled.png`;
    let outMime = 'image/png';
    if (!blob || blob.size > 28 * 1024 * 1024) {
      blob = await toBlobAsync('image/jpeg', 0.95);
      outName = `${baseName}_scaled.jpg`;
      outMime = 'image/jpeg';
    }
    if (!blob) {
      throw new Error('Gagal mengonversi hasil resize ke blob.');
    }
    return new File([blob], outName, { type: outMime });
  } finally {
    URL.revokeObjectURL(objUrl);
  }
}

function showOversizedResizeAlert(boxId, file, width, height, onResized) {
  const dimsText = (width && height)
    ? `(${width} x ${height} px = ${((width * height) / 1_000_000).toFixed(2)} MP)`
    : '(melebihi 8.00 MP)';
  const msg = `Dimensi gambar terlalu besar ${dimsText}. Batas keamanan server maksimal 8.00 MP (8.000.000 piksel). Anda dapat memperkecil gambar ini 1-klik langsung di browser sebelum diproses.`;
  setInlineAlert(boxId, 'error', 'Resolusi Gambar Terlalu Besar (>8 MP)', msg, {
    label: 'Perkecil Otomatis ke ≤ 8 MP (Di Browser)',
    onClick: async (btn) => {
      const origLabel = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Memperkecil di browser...';
      try {
        const resized = await downscaleImageFileToSafeLimit(file);
        showToast(`Gambar diperkecil di browser (${formatBytes(resized.size)}) dan siap diproses.`, 'success', 'Resolusi Aman');
        onResized(resized);
      } catch (err) {
        btn.disabled = false;
        btn.textContent = origLabel;
        showToast(err.message || 'Gagal memperkecil gambar di browser.', 'error');
      }
    },
  });
}

function validateImageFileBeforeRead(file, alertBoxId, contextLabel = 'Gambar') {
  if (!file) return false;
  if (typeof file.size === 'number' && file.size === 0) {
    const msg = `${contextLabel} kosong (0 byte). Pilih file gambar yang valid.`;
    setInlineAlert(alertBoxId, 'error', 'File Kosong', msg);
    showToast(msg, 'error', 'File Tidak Valid');
    return false;
  }
  if (typeof file.size === 'number' && file.size > MAX_UPLOAD_BYTES) {
    const msg = `${contextLabel} terlalu besar (${formatBytes(file.size)}). Batas maksimal unggahan adalah 32 MB. Kompres atau perkecil resolusi gambar terlebih dahulu.`;
    setInlineAlert(alertBoxId, 'error', 'Ukuran File Melebihi Batas 32 MB', msg);
    showToast(msg, 'error', 'File Terlalu Besar (>32 MB)');
    return false;
  }
  if (file.type && !ALLOWED_IMAGE_TYPES.has(file.type.toLowerCase())) {
    const msg = `Format file "${file.type}" tidak didukung. Gunakan PNG, JPEG, BMP, atau WebP.`;
    setInlineAlert(alertBoxId, 'error', 'Format File Tidak Didukung', msg);
    showToast(msg, 'error', 'Format Tidak Didukung');
    return false;
  }
  return true;
}

function base64ToUint8Array(b64) {
  const bin = atob(b64);
  const len = bin.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function base64ToObjectUrl(b64, slotKey, mime = 'image/png') {
  if (!b64) return '';
  try {
    if (slotKey && state.objectUrls[slotKey] && typeof URL !== 'undefined' && URL.revokeObjectURL) {
      URL.revokeObjectURL(state.objectUrls[slotKey]);
      state.objectUrls[slotKey] = null;
    }
    if (typeof Blob !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
      const bytes = base64ToUint8Array(b64);
      const blob = new Blob([bytes], { type: mime });
      const url = URL.createObjectURL(blob);
      if (slotKey) state.objectUrls[slotKey] = url;
      return url;
    }
  } catch (_err) {
    // Fallback to data URI in restricted/mock environments
  }
  return `data:${mime};base64,${b64}`;
}

function base64ToFile(b64, filename = 'stego_image.png', mime = 'image/png') {
  try {
    const bytes = base64ToUint8Array(b64);
    if (typeof File !== 'undefined') {
      return new File([bytes], filename, { type: mime });
    }
    if (typeof Blob !== 'undefined') {
      const blob = new Blob([bytes], { type: mime });
      blob.name = filename;
      return blob;
    }
  } catch (_err) {
    // Fallback stub
  }
  return { name: filename, type: mime, _b64: b64 };
}

// ---------------------------------------------------------------------------
//  Non-Blocking Cyber Toast Notification System
// ---------------------------------------------------------------------------
function showToast(message, type = 'info', title = '') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const styles = {
    info: {
      border: 'border-cyan-500/50',
      bg: 'bg-slate-950/95',
      text: 'text-cyan-300',
      icon: 'info',
      defaultTitle: 'Info Sistem',
    },
    success: {
      border: 'border-emerald-500/50',
      bg: 'bg-slate-950/95',
      text: 'text-emerald-300',
      icon: 'check-circle-2',
      defaultTitle: 'Berhasil',
    },
    warning: {
      border: 'border-amber-500/50',
      bg: 'bg-slate-950/95',
      text: 'text-amber-300',
      icon: 'alert-triangle',
      defaultTitle: 'Peringatan',
    },
    error: {
      border: 'border-rose-500/60',
      bg: 'bg-slate-950/95',
      text: 'text-rose-300',
      icon: 'shield-alert',
      defaultTitle: 'Error / Peringatan Keamanan',
    },
  };
  const cfg = styles[type] || styles.info;
  const heading = title || cfg.defaultTitle;

  const toast = document.createElement('div');
  toast.className = `pointer-events-auto flex items-start justify-between gap-3 p-3.5 rounded-2xl border ${cfg.border} ${cfg.bg} shadow-2xl backdrop-blur-xl transition-all duration-300`;
  toast.innerHTML = `
    <div class="flex items-start space-x-2.5 min-w-0">
      <i data-lucide="${cfg.icon}" class="w-4 h-4 ${cfg.text} shrink-0 mt-0.5"></i>
      <div class="text-xs font-mono space-y-0.5 min-w-0">
        <p class="font-bold ${cfg.text}">${escapeHtml(heading)}</p>
        <p class="text-slate-300 break-words leading-relaxed">${escapeHtml(message)}</p>
      </div>
    </div>
    <button type="button" data-toast-close="1" class="text-slate-500 hover:text-slate-200 transition-colors shrink-0" aria-label="Tutup notifikasi">
      <i data-lucide="x" class="w-3.5 h-3.5"></i>
    </button>
  `;

  const closeBtn = toast.querySelector('[data-toast-close]');
  const removeToast = () => {
    if (toast.parentNode) toast.parentNode.removeChild(toast);
  };
  if (closeBtn) closeBtn.addEventListener('click', removeToast);

  container.appendChild(toast);
  refreshIcons();
  setTimeout(removeToast, 5000);
}

// ---------------------------------------------------------------------------
//  Tab Switching & Lab Mode Switching
// ---------------------------------------------------------------------------
function switchTab(tab) {
  // Leaving the Robustness Lab hides the Stop button, so a running Auto
  // Stress-Test would otherwise keep going with no way to stop it.
  if (state.suiteRunning && tab !== 'robustness') {
    stopStressSuite();
  }
  state.activeTab = tab;
  document.querySelectorAll('.tab-content').forEach((el) => el.classList.add('hidden'));
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.remove(
      'active',
      'bg-gradient-to-r',
      'from-cyan-500/20',
      'to-blue-500/20',
      'text-cyan-300',
      'border',
      'border-cyan-500/40',
      'shadow-sm',
      'shadow-cyan-500/10'
    );
    btn.classList.add('text-slate-400');
  });

  const sec = document.getElementById(`section-${tab}`);
  const btn = document.getElementById(`tab-btn-${tab}`);
  if (sec) sec.classList.remove('hidden');
  if (btn) {
    btn.classList.add(
      'active',
      'bg-gradient-to-r',
      'from-cyan-500/20',
      'to-blue-500/20',
      'text-cyan-300',
      'border',
      'border-cyan-500/40',
      'shadow-sm',
      'shadow-cyan-500/10'
    );
    btn.classList.remove('text-slate-400');
  }
}

function switchLabMode(mode) {
  if (mode === 'benchmark' || mode === 'suite' || mode === 'single') {
    state.labMode = mode;
  } else {
    state.labMode = 'single';
  }
  // Switching away from the Stress-Test view hides its controls; stop any run
  // in progress so the user is never left with an unstoppable background test.
  if (state.suiteRunning && state.labMode !== 'suite') {
    stopStressSuite();
  }
  const isBench = state.labMode === 'benchmark';
  const isSuite = state.labMode === 'suite';
  const isSingle = state.labMode === 'single';

  const singleCtrl = document.getElementById('attack-single-controls');
  const benchCtrl = document.getElementById('attack-benchmark-panel');
  const singleTypeCtrl = document.getElementById('attack-single-type-controls');
  const suiteCtrl = document.getElementById('attack-suite-controls');
  const singleRes = document.getElementById('attack-single-results');
  const suiteRes = document.getElementById('attack-suite-results');
  const benchRes = document.getElementById('attack-benchmark-results');
  const btnAttack = document.getElementById('btn-run-attack');
  const suiteBtns = document.getElementById('suite-action-buttons');
  const btnBench = document.getElementById('btn-run-benchmark');
  const tabSingle = document.getElementById('btn-lab-mode-single');
  const tabSuite = document.getElementById('btn-lab-mode-suite');
  const tabBench = document.getElementById('btn-lab-mode-benchmark');

  if (singleCtrl) singleCtrl.classList.toggle('hidden', isBench);
  if (benchCtrl) benchCtrl.classList.toggle('hidden', !isBench);
  if (singleTypeCtrl) singleTypeCtrl.classList.toggle('hidden', isSuite);
  if (suiteCtrl) suiteCtrl.classList.toggle('hidden', !isSuite);
  if (singleRes) singleRes.classList.toggle('hidden', !isSingle);
  if (suiteRes) suiteRes.classList.toggle('hidden', !isSuite);
  if (benchRes) benchRes.classList.toggle('hidden', !isBench);
  if (btnAttack) btnAttack.classList.toggle('hidden', !isSingle);
  if (suiteBtns) suiteBtns.classList.toggle('hidden', !isSuite);
  if (btnBench) btnBench.classList.toggle('hidden', !isBench);

  const inactiveCls = 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold text-slate-400 hover:text-slate-200 transition-all';
  if (tabSingle) {
    tabSingle.className = isSingle
      ? 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 transition-all'
      : inactiveCls;
  }
  if (tabSuite) {
    tabSuite.className = isSuite
      ? 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 transition-all'
      : inactiveCls;
  }
  if (tabBench) {
    tabBench.className = isBench
      ? 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 transition-all'
      : inactiveCls;
  }

  clearInlineAlert('attack-alert-box');

  if (isBench && !state.benchFile && state.encodeFile) {
    handleBenchFile(state.encodeFile);
    const encMsg = document.getElementById('encode-message');
    const benchMsg = document.getElementById('bench-message');
    if (encMsg && benchMsg && encMsg.value.trim()) {
      benchMsg.value = encMsg.value;
    }
  } else if (isBench && state.benchFile) {
    validateBenchPayloadBudget();
  }
}

// ---------------------------------------------------------------------------
//  Password Visibility & Entropy Estimation
// ---------------------------------------------------------------------------
function togglePasswordVisibility(inputId) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  inp.type = inp.type === 'password' ? 'text' : 'password';
}

function estimatePasswordEntropyBits(password) {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9\u0080-\uFFFF]/.test(password)) pool += 33;
  if (/[\u0080-\uFFFF]/.test(password)) pool += 64;
  pool = Math.max(pool, 2);
  const uniqueChars = new Set(Array.from(password)).size;
  const density = 0.5 + 0.5 * (uniqueChars / password.length);
  return Math.round(password.length * Math.log2(pool) * density * 10) / 10;
}

function updateKeyStrengthUI() {
  const keyEl = document.getElementById('encode-key');
  const wrap = document.getElementById('encode-key-strength-wrap');
  const bar = document.getElementById('encode-key-strength-bar');
  const label = document.getElementById('encode-key-strength-label');
  if (!keyEl || !wrap || !bar || !label) return;

  const pwd = keyEl.value || '';
  if (!pwd) {
    wrap.classList.add('hidden');
    bar.style.width = '0%';
    return;
  }

  wrap.classList.remove('hidden');
  const bits = estimatePasswordEntropyBits(pwd);
  const pct = Math.min(100, Math.round((bits / 96) * 100));
  bar.style.width = `${pct}%`;

  let tier = 'Lemah (Weak)';
  let colorText = 'text-rose-400 font-bold';
  let colorBar = 'bg-rose-500';
  if (bits >= 80) {
    tier = 'Sangat Kuat (Military-Grade)';
    colorText = 'text-emerald-400 font-bold';
    colorBar = 'bg-emerald-400';
  } else if (bits >= 56) {
    tier = 'Kuat (Strong)';
    colorText = 'text-cyan-400 font-bold';
    colorBar = 'bg-cyan-400';
  } else if (bits >= 36) {
    tier = 'Sedang (Moderate)';
    colorText = 'text-amber-400 font-bold';
    colorBar = 'bg-amber-400';
  }

  label.className = colorText;
  label.textContent = `${tier} (~${bits} bits)`;
  bar.className = `h-full transition-all duration-300 ${colorBar}`;
}

// ---------------------------------------------------------------------------
//  Drag & Drop Setup Helper
// ---------------------------------------------------------------------------
function setupDropzone(dropzoneId, inputId, onFileSelected) {
  const zone = document.getElementById(dropzoneId);
  const input = document.getElementById(inputId);
  if (!zone || !input) return;

  zone.addEventListener('click', (e) => {
    if (e.target.closest('button')) return;
    input.click();
  });

  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    zone.classList.add('border-cyan-400', 'bg-cyan-950/20');
  });

  zone.addEventListener('dragleave', () => {
    zone.classList.remove('border-cyan-400', 'bg-cyan-950/20');
  });

  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('border-cyan-400', 'bg-cyan-950/20');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      onFileSelected(e.dataTransfer.files[0]);
    }
  });

  input.addEventListener('change', () => {
    if (input.files && input.files[0]) {
      onFileSelected(input.files[0]);
    }
  });
}

// ---------------------------------------------------------------------------
//  Encode Dropzone & Capacity
// ---------------------------------------------------------------------------
function handleEncodeFile(file) {
  clearInlineAlert('encode-alert-box');
  if (!validateImageFileBeforeRead(file, 'encode-alert-box', 'Cover Image')) {
    const inputEl = document.getElementById('encode-image-input');
    if (inputEl) inputEl.value = '';
    return;
  }

  state.encodeFile = file;
  state.imageWidth = 0;
  state.imageHeight = 0;
  state.maxCapacity = 0;
  state.lsbCapacity = 0;
  state.robustCapacity = 0;
  state.lastCapacityError = '';
  const reader = new FileReader();
  reader.onload = (e) => {
    if (state.encodeFile !== file) return;
    const promptEl = document.getElementById('encode-dropzone-prompt');
    const previewEl = document.getElementById('encode-dropzone-preview');
    const previewImg = document.getElementById('encode-preview-img');
    const previewName = document.getElementById('encode-preview-name');
    if (promptEl) promptEl.classList.add('hidden');
    if (previewEl) previewEl.classList.remove('hidden');
    if (previewImg) previewImg.src = e.target.result;
    if (previewName) previewName.textContent = `${file.name} (${formatBytes(file.size)})`;

    const img = new Image();
    img.onload = () => {
      if (state.encodeFile !== file) return;
      state.imageWidth = img.width;
      state.imageHeight = img.height;
      const totalPx = img.width * img.height;
      const dimsEl = document.getElementById('encode-preview-dims');
      const coverView = document.getElementById('img-cover-view');
      if (dimsEl) dimsEl.textContent = `${img.width} x ${img.height} px • ${(totalPx / 1_000_000).toFixed(2)} MP`;
      if (coverView) coverView.src = e.target.result;

      if (totalPx > MAX_IMAGE_PIXELS) {
        state.lastCapacityError = `Dimensi gambar terlalu besar (${img.width} x ${img.height} px = ${(totalPx / 1_000_000).toFixed(2)} MP). Batas keamanan server maksimal 8.00 MP.`;
        updateCapacityUI();
        showToast(state.lastCapacityError, 'error', 'Dimensi Melebihi Batas');
        return;
      }
      updateCapacity();
    };
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

function clearEncodeImage(e) {
  if (e && e.stopPropagation) e.stopPropagation();
  state.encodeFile = null;
  state.maxCapacity = 0;
  state.lsbCapacity = 0;
  state.robustCapacity = 0;
  state.isUniformColor = false;
  state.imageWidth = 0;
  state.imageHeight = 0;
  state.lastCapacityError = '';
  const promptEl = document.getElementById('encode-dropzone-prompt');
  const previewEl = document.getElementById('encode-dropzone-preview');
  const inputEl = document.getElementById('encode-image-input');
  if (promptEl) promptEl.classList.remove('hidden');
  if (previewEl) previewEl.classList.add('hidden');
  if (inputEl) inputEl.value = '';
  clearInlineAlert('encode-alert-box');
  updateCapacityUI();
}

function getEncodeMode() {
  const checked = document.querySelector('input[name="encode-mode"]:checked');
  return checked ? checked.value : 'lsb';
}

async function updateCapacity() {
  const file = state.encodeFile;
  const mode = getEncodeMode();
  state.maxCapacity = 0;
  state.lastCapacityError = '';
  updateCapacityUI();
  if (!file) return;

  const form = new FormData();
  form.append('image', file);
  form.append('mode', mode);
  try {
    const res = await fetch('/api/capacity', { method: 'POST', body: form });
    const data = await res.json();
    if (state.encodeFile !== file || getEncodeMode() !== mode) return;
    if (!res.ok || data.error) {
      state.lastCapacityError = data.error || 'Gagal menghitung kapasitas gambar.';
      if (/exceed safety limit|8,000,000 pixels/i.test(state.lastCapacityError)) {
        showOversizedResizeAlert('encode-alert-box', file, state.imageWidth, state.imageHeight, handleEncodeFile);
      } else {
        setInlineAlert('encode-alert-box', 'error', 'Validasi Gambar Gagal', state.lastCapacityError);
      }
      showToast(state.lastCapacityError, 'error', 'Cek Kapasitas Gagal');
      updateCapacityUI();
      return;
    }
    state.maxCapacity = data.capacity_bytes || 0;
    state.lsbCapacity = data.lsb_capacity_bytes ?? state.maxCapacity;
    state.robustCapacity = data.robust_capacity_bytes ?? (mode === 'robust' ? state.maxCapacity : 0);
    state.isUniformColor = Boolean(data.is_uniform_color);
    state.imageWidth = data.image_width || state.imageWidth;
    state.imageHeight = data.image_height || state.imageHeight;
    if (typeof data.crypto_overhead_bytes === 'number') {
      state.cryptoOverheadBytes = data.crypto_overhead_bytes;
    }
    updateCapacityUI();
  } catch (err) {
    if (state.encodeFile !== file || getEncodeMode() !== mode) return;
    state.lastCapacityError = `Gagal menghubungi server kapasitas: ${err.message}`;
    setInlineAlert('encode-alert-box', 'error', 'Koneksi Gagal', state.lastCapacityError);
    showToast(state.lastCapacityError, 'error');
  }
}

function updateCapacityUI() {
  const msgEl = document.getElementById('encode-message');
  const keyEl = document.getElementById('encode-key');
  const labelEl = document.getElementById('capacity-label');
  const bar = document.getElementById('capacity-bar');
  const noteEl = document.getElementById('capacity-overhead-note');
  const compareEl = document.getElementById('capacity-mode-compare');

  const mode = getEncodeMode();
  const rawText = msgEl ? msgEl.value || '' : '';
  const rawBytes = new TextEncoder().encode(rawText).length;
  const hasKey = Boolean(keyEl && keyEl.value);
  const overhead = hasKey ? (state.cryptoOverheadBytes || 49) : 0;
  const totalBytes = rawBytes + overhead;
  const cap = state.maxCapacity || 0;

  if (labelEl) {
    labelEl.textContent = `${totalBytes} / ${cap} bytes`;
  }

  const pct = cap > 0 ? Math.min(100, (totalBytes / cap) * 100) : 0;
  if (bar) {
    bar.style.width = `${pct}%`;
    bar.classList.remove('bg-cyan-500', 'bg-amber-400', 'bg-rose-500');
    if (cap > 0 && totalBytes > cap) {
      bar.classList.add('bg-rose-500');
    } else if (pct > 90) {
      bar.classList.add('bg-rose-500');
    } else if (pct > 75) {
      bar.classList.add('bg-amber-400');
    } else {
      bar.classList.add('bg-cyan-500');
    }
  }

  if (noteEl) {
    if (cap > 0 && totalBytes > cap) {
      noteEl.className = 'text-[10px] font-mono text-rose-400 font-bold';
      noteEl.textContent = `Pesan melebihi batas sebanyak ${totalBytes - cap} B! Ringkas pesan atau pindah ke Mode LSB.`;
    } else if (hasKey) {
      noteEl.className = 'text-[10px] font-mono text-cyan-300';
      noteEl.textContent = `Isi pesan: ${rawBytes}B teks + ${overhead}B AES-256-GCM (data pengaman kunci).`;
    } else {
      noteEl.className = 'text-[10px] font-mono text-slate-400';
      noteEl.textContent = 'Teks biasa (0B tambahan). Isi Stego-Key jika ingin mengunci pesan dengan enkripsi AES-256-GCM.';
    }
  }

  if (compareEl) {
    if (state.encodeFile && (state.lsbCapacity > 0 || state.robustCapacity > 0)) {
      compareEl.classList.remove('hidden');
      compareEl.textContent = `Daya Tampung Gambar Ini: Mode LSB = ${formatBytes(state.lsbCapacity)} (${state.lsbCapacity.toLocaleString()} B) | Mode Robust = ${formatBytes(state.robustCapacity)} (${state.robustCapacity.toLocaleString()} B)`;
    } else {
      compareEl.classList.add('hidden');
      compareEl.textContent = '';
    }
  }

  // Update persistent validation alert for Encode tab
  if (state.lastCapacityError) {
    if (
      state.encodeFile
      && ((state.imageWidth * state.imageHeight > MAX_IMAGE_PIXELS)
        || /exceed safety limit|8,000,000 pixels|Dimensi gambar terlalu besar/i.test(state.lastCapacityError))
    ) {
      showOversizedResizeAlert('encode-alert-box', state.encodeFile, state.imageWidth, state.imageHeight, handleEncodeFile);
    } else {
      setInlineAlert('encode-alert-box', 'error', 'Batas Gambar Terlampaui', state.lastCapacityError);
    }
    return;
  }

  if (rawBytes > MAX_MESSAGE_BYTES) {
    setInlineAlert(
      'encode-alert-box',
      'error',
      'Pesan Terlalu Panjang (>256 KB)',
      `Panjang pesan ${formatBytes(rawBytes)} melebihi batas maksimal server (256 KB).`
    );
    return;
  }

  if (state.encodeFile) {
    if (mode === 'robust' && state.isUniformColor) {
      setInlineAlert(
        'encode-alert-box',
        'error',
        'Gambar Polos Tidak Didukung Mode Robust',
        'Semua piksel gambar ini berwarna polos/seragam. Mode Robust butuh gambar yang memiliki tekstur dan variasi warna (seperti foto). Gunakan foto bertekstur atau pindah ke Mode LSB.'
      );
      return;
    }
    if (mode === 'robust' && cap <= 0) {
      setInlineAlert(
        'encode-alert-box',
        'error',
        'Resolusi Gambar Terlalu Kecil untuk Mode Robust',
        'Mode Robust membutuhkan gambar minimal sekitar 128x128 px agar cukup menampung penanda & data cadangan anti-rusak Reed-Solomon. Gunakan gambar lebih besar atau pindah ke Mode LSB.'
      );
      return;
    }
    if (cap > 0 && totalBytes > cap) {
      const overBy = totalBytes - cap;
      if (mode === 'robust' && state.lsbCapacity >= totalBytes) {
        setInlineAlert(
          'encode-alert-box',
          'warning',
          'Payload Terlalu Besar untuk Mode Robust DCT+ECC',
          `Total ukuran pesan (${totalBytes} B${hasKey ? ', termasuk +49B pengaman AES' : ''}) melebihi kapasitas Mode Robust gambar ini (${cap} B, kelebihan ${overBy} B). Kapasitas Mode Robust memang jauh lebih kecil karena menyisipkan data cadangan anti-rusak (Reed-Solomon) & pengulangan 7x. Ringkas pesan, gunakan gambar lebih besar, atau pindah ke Mode LSB (muat s/d ${state.lsbCapacity.toLocaleString()} B).`
        );
      } else {
        setInlineAlert(
          'encode-alert-box',
          'warning',
          'Payload Melebihi Kapasitas Gambar',
          `Total ukuran pesan (${totalBytes} B) melebihi kapasitas maksimal mode ${mode.toUpperCase()} (${cap} B, kelebihan ${overBy} B). Ringkas pesan atau unggah gambar dengan resolusi lebih besar.`
        );
      }
      return;
    }
    if (mode === 'robust' && hasKey && cap > 0 && cap <= overhead + 16) {
      setInlineAlert(
        'encode-alert-box',
        'info',
        'Ruang Sisa Robust Sangat Terbatas',
        `Kapasitas Mode Robust gambar ini ${cap} B. Karena kunci password memakai 49 B data pengaman AES-256-GCM, sisa ruang pesan tinggal ~${Math.max(0, cap - overhead)} B.`
      );
      return;
    }
  }

  clearInlineAlert('encode-alert-box');
}

function handleMessageInput() {
  const msgEl = document.getElementById('encode-message');
  const countEl = document.getElementById('message-char-count');
  const msg = msgEl ? msgEl.value : '';
  const byteLen = new TextEncoder().encode(msg).length;
  if (countEl) countEl.textContent = `${msg.length} karakter (${byteLen} B)`;
  updateCapacityUI();
}

function handleKeyInput() {
  updateKeyStrengthUI();
  updateCapacityUI();
}

// ---------------------------------------------------------------------------
//  Decode, Attack & Benchmark Dropzones
// ---------------------------------------------------------------------------
function handleDecodeFile(file) {
  clearInlineAlert('decode-alert-box');
  if (!validateImageFileBeforeRead(file, 'decode-alert-box', 'Stego-Image')) {
    const inputEl = document.getElementById('decode-image-input');
    if (inputEl) inputEl.value = '';
    return;
  }

  state.decodeFile = file;
  const reader = new FileReader();
  reader.onload = (e) => {
    if (state.decodeFile !== file) return;
    const promptEl = document.getElementById('decode-dropzone-prompt');
    const previewEl = document.getElementById('decode-dropzone-preview');
    const previewImg = document.getElementById('decode-preview-img');
    const previewName = document.getElementById('decode-preview-name');
    if (promptEl) promptEl.classList.add('hidden');
    if (previewEl) previewEl.classList.remove('hidden');
    if (previewImg) previewImg.src = e.target.result;
    if (previewName) previewName.textContent = `${file.name} (${formatBytes(file.size)})`;

    if (/\.(jpe?g|webp)$/i.test(file.name || '')) {
      setInlineAlert(
        'decode-alert-box',
        'warning',
        'Peringatan Format Kompresi (.JPG / .WebP)',
        'File JPEG/WebP memakai kompresi yang memangkas detail gambar sehingga bisa merusak pesan LSB. Pastikan file yang diunggah adalah PNG utuh atau gunakan Mode Robust.'
      );
    }
  };
  reader.readAsDataURL(file);
}

function clearDecodeImage(e) {
  if (e && e.stopPropagation) e.stopPropagation();
  state.decodeFile = null;
  const promptEl = document.getElementById('decode-dropzone-prompt');
  const previewEl = document.getElementById('decode-dropzone-preview');
  const inputEl = document.getElementById('decode-image-input');
  if (promptEl) promptEl.classList.remove('hidden');
  if (previewEl) previewEl.classList.add('hidden');
  if (inputEl) inputEl.value = '';
  clearInlineAlert('decode-alert-box');
}

function handleAttackFile(file) {
  clearInlineAlert('attack-alert-box');
  if (!validateImageFileBeforeRead(file, 'attack-alert-box', 'Target Stego-Image')) {
    const inputEl = document.getElementById('attack-image-input');
    if (inputEl) inputEl.value = '';
    return;
  }

  state.attackFile = file;
  const reader = new FileReader();
  reader.onload = (e) => {
    if (state.attackFile !== file) return;
    const promptEl = document.getElementById('attack-dropzone-prompt');
    const previewEl = document.getElementById('attack-dropzone-preview');
    const previewImg = document.getElementById('attack-preview-img');
    const previewName = document.getElementById('attack-preview-name');
    if (promptEl) promptEl.classList.add('hidden');
    if (previewEl) previewEl.classList.remove('hidden');
    if (previewImg) previewImg.src = e.target.result;
    if (previewName) previewName.textContent = `${file.name} (${formatBytes(file.size)})`;
  };
  reader.readAsDataURL(file);
}

function clearAttackImage(e) {
  if (e && e.stopPropagation) e.stopPropagation();
  state.attackFile = null;
  const promptEl = document.getElementById('attack-dropzone-prompt');
  const previewEl = document.getElementById('attack-dropzone-preview');
  const inputEl = document.getElementById('attack-image-input');
  if (promptEl) promptEl.classList.remove('hidden');
  if (previewEl) previewEl.classList.add('hidden');
  if (inputEl) inputEl.value = '';
  clearInlineAlert('attack-alert-box');
}

function handleBenchFile(file) {
  clearInlineAlert('attack-alert-box');
  if (!validateImageFileBeforeRead(file, 'attack-alert-box', 'Cover Arena')) {
    const inputEl = document.getElementById('bench-image-input');
    if (inputEl) inputEl.value = '';
    return;
  }

  state.benchFile = file;
  state.benchRobustCapacity = null;
  state.benchIsUniform = false;
  state.benchOversized = false;
  const reader = new FileReader();
  reader.onload = (e) => {
    if (state.benchFile !== file) return;
    const promptEl = document.getElementById('bench-dropzone-prompt');
    const previewEl = document.getElementById('bench-dropzone-preview');
    const previewImg = document.getElementById('bench-preview-img');
    const previewName = document.getElementById('bench-preview-name');
    if (promptEl) promptEl.classList.add('hidden');
    if (previewEl) previewEl.classList.remove('hidden');
    if (previewImg) previewImg.src = e.target.result;
    if (previewName) previewName.textContent = `${file.name} (${formatBytes(file.size)})`;
    checkBenchCapacity(file);
  };
  reader.readAsDataURL(file);
}

async function checkBenchCapacity(file) {
  if (!file || typeof fetch !== 'function') return;
  const form = new FormData();
  form.append('image', file);
  form.append('mode', 'robust');
  try {
    const res = await fetch('/api/capacity', { method: 'POST', body: form });
    const data = await res.json();
    if (state.benchFile !== file) return;
    if (!res.ok || data.error) {
      const errMsg = data.error || 'Gambar tidak dapat diproses.';
      if (/exceed safety limit|8,000,000 pixels/i.test(errMsg)) {
        state.benchOversized = true;
        showOversizedResizeAlert('attack-alert-box', file, 0, 0, handleBenchFile);
      } else {
        state.benchOversized = false;
        setInlineAlert('attack-alert-box', 'error', 'Cover Arena Tidak Valid', errMsg);
      }
      return;
    }
    state.benchOversized = false;
    state.benchRobustCapacity = data.robust_capacity_bytes ?? data.capacity_bytes ?? 0;
    state.benchIsUniform = Boolean(data.is_uniform_color);
    validateBenchPayloadBudget();
  } catch (_err) {
    // Ignore transient network errors during background precheck
  }
}

function validateBenchPayloadBudget() {
  if (state.labMode !== 'benchmark' || !state.benchFile) return true;
  if (state.benchOversized) {
    showOversizedResizeAlert('attack-alert-box', state.benchFile, 0, 0, handleBenchFile);
    return false;
  }
  if (state.benchIsUniform) {
    setInlineAlert(
      'attack-alert-box',
      'error',
      'Gambar Polos Tidak Didukung Arena Robust',
      'Arena menguji Mode LSB vs Mode Robust sekaligus. Gambar polos tidak cocok untuk Mode Robust. Pilih foto/gambar bertekstur.'
    );
    return false;
  }
  const msg = document.getElementById('bench-message')?.value || '';
  const key = document.getElementById('bench-key')?.value || '';
  const rawBytes = new TextEncoder().encode(msg).length;
  const overhead = key ? (state.cryptoOverheadBytes || 49) : 0;
  const totalBytes = rawBytes + overhead;

  if (state.benchRobustCapacity !== null && state.benchRobustCapacity <= 0) {
    setInlineAlert(
      'attack-alert-box',
      'error',
      'Resolusi Gambar Terlalu Kecil untuk Arena Robust',
      'Gambar terlalu kecil untuk menampung penanda & cadangan anti-rusak Mode Robust. Gunakan gambar lebih besar (>= 128x128 px).'
    );
    return false;
  }
  if (state.benchRobustCapacity !== null && totalBytes > state.benchRobustCapacity) {
    setInlineAlert(
      'attack-alert-box',
      'warning',
      'Pesan Uji Terlalu Besar untuk Mode Robust di Arena',
      `Ukuran pesan uji (${totalBytes} B) melebihi daya tampung Mode Robust gambar ini (${state.benchRobustCapacity} B). Ringkas pesan uji atau gunakan gambar lebih besar.`
    );
    return false;
  }
  clearInlineAlert('attack-alert-box');
  return true;
}

function clearBenchFile(e) {
  if (e && e.stopPropagation) e.stopPropagation();
  state.benchFile = null;
  state.benchRobustCapacity = null;
  state.benchIsUniform = false;
  state.benchOversized = false;
  const promptEl = document.getElementById('bench-dropzone-prompt');
  const previewEl = document.getElementById('bench-dropzone-preview');
  const inputEl = document.getElementById('bench-image-input');
  if (promptEl) promptEl.classList.remove('hidden');
  if (previewEl) previewEl.classList.add('hidden');
  if (inputEl) inputEl.value = '';
  clearInlineAlert('attack-alert-box');
}

// ---------------------------------------------------------------------------
//  Attack Slider Configuration
// ---------------------------------------------------------------------------
const ATTACK_CONFIGS = {
  brightness: { min: -50, max: 50, step: 1, val: 10, label: 'Delta Kecerahan:', toEngine: (v) => v },
  gaussian_noise: { min: 0, max: 30, step: 1, val: 5, label: 'Sigma Noise:', toEngine: (v) => v },
  noise: { min: 0, max: 20, step: 1, val: 2, label: 'Kepadatan Salt & Pepper:', toEngine: (v) => v / 100 },
  speckle: { min: 0, max: 20, step: 1, val: 4, label: 'Varians Speckle:', toEngine: (v) => v / 100 },
  gaussian_blur: { min: 0, max: 5, step: 0.1, val: 0.6, label: 'Sigma Blur:', toEngine: (v) => v },
  blur: { min: 0, max: 5, step: 0.1, val: 0.6, label: 'Sigma Blur:', toEngine: (v) => v },
  median_blur: { min: 3, max: 15, step: 2, val: 3, label: 'Kernel Median:', toEngine: (v) => v },
  sharpen: { min: 0, max: 3, step: 0.1, val: 1, label: 'Kekuatan Sharpen:', toEngine: (v) => v },
  jpeg: { min: 10, max: 95, step: 1, val: 75, label: 'JPEG Quality:', toEngine: (v) => v },
  rotate: { min: -45, max: 45, step: 1, val: 5, label: 'Sudut Rotasi (°):', toEngine: (v) => v },
  crop: { min: 1, max: 40, step: 1, val: 10, label: 'Potong Tepi:', toEngine: (v) => v / 100 },
  contrast: { min: 50, max: 200, step: 1, val: 120, label: 'Faktor Kontras:', toEngine: (v) => v / 100 },
  histogram_eq: { min: 0, max: 1, step: 1, val: 0, label: 'Tanpa Parameter:', toEngine: (v) => v },
  resize: { min: 10, max: 100, step: 1, val: 80, label: 'Skala Resize:', toEngine: (v) => v / 100 },
};

function getAttackConfig(type) {
  return ATTACK_CONFIGS[type] || ATTACK_CONFIGS.brightness;
}

function formatAttackValue(type, raw) {
  const v = parseFloat(raw);
  if (type === 'resize') return `${v}%`;
  if (type === 'noise' || type === 'speckle' || type === 'crop') return `${v}%`;
  if (type === 'contrast') return `${(v / 100).toFixed(2)}x`;
  if (type === 'median_blur') return `${v} px`;
  return `${v}`;
}

function updateAttackSliders() {
  const typeEl = document.getElementById('attack-type');
  const slider = document.getElementById('attack-intensity');
  const label = document.getElementById('attack-intensity-label');
  const valEl = document.getElementById('attack-intensity-val');
  if (!typeEl || !slider || !label || !valEl) return;

  const type = typeEl.value;
  const cfg = getAttackConfig(type);
  slider.min = cfg.min;
  slider.max = cfg.max;
  slider.step = cfg.step;
  slider.value = cfg.val;
  label.textContent = cfg.label;
  const noParam = type === 'histogram_eq';
  slider.disabled = noParam;
  slider.classList.toggle('opacity-40', noParam);
  slider.classList.toggle('cursor-not-allowed', noParam);
  valEl.textContent = noParam ? 'N/A' : formatAttackValue(type, cfg.val);
}

function updateAttackIntensityDisplay() {
  const typeEl = document.getElementById('attack-type');
  const slider = document.getElementById('attack-intensity');
  const valueEl = document.getElementById('attack-intensity-val');
  if (!typeEl || !slider || !valueEl) return;
  valueEl.textContent = typeEl.value === 'histogram_eq' ? 'N/A' : formatAttackValue(typeEl.value, slider.value);
}

// ---------------------------------------------------------------------------
//  Encode Submit & Result Rendering
// ---------------------------------------------------------------------------
async function submitEncode() {
  if (!state.encodeFile) {
    const msg = 'Pilih Cover Image terlebih dahulu sebelum menyisipkan pesan.';
    setInlineAlert('encode-alert-box', 'warning', 'Cover Image Belum Dipilih', msg);
    showToast(msg, 'warning', 'Cover Image Kosong');
    return;
  }
  const messageEl = document.getElementById('encode-message');
  const message = messageEl ? messageEl.value : '';
  if (!message) {
    const msg = 'Tulis pesan rahasia yang ingin disisipkan terlebih dahulu.';
    setInlineAlert('encode-alert-box', 'warning', 'Pesan Masih Kosong', msg);
    showToast(msg, 'warning', 'Pesan Kosong');
    return;
  }
  if (state.lastCapacityError) {
    showToast(state.lastCapacityError, 'error', 'Gambar Tidak Memenuhi Syarat');
    return;
  }

  const mode = getEncodeMode();
  const keyVal = document.getElementById('encode-key')?.value || '';
  const rawBytes = new TextEncoder().encode(message).length;
  const totalBytes = rawBytes + (keyVal ? (state.cryptoOverheadBytes || 49) : 0);

  if (rawBytes > MAX_MESSAGE_BYTES) {
    const msg = `Pesan terlalu panjang (${formatBytes(rawBytes)}). Batas maksimal adalah 256 KB.`;
    setInlineAlert('encode-alert-box', 'error', 'Pesan Melebihi Batas 256 KB', msg);
    showToast(msg, 'error', 'Payload Terlalu Besar');
    return;
  }
  if (mode === 'robust' && state.isUniformColor) {
    const msg = 'Gambar polos (satu warna) tidak bisa diproses di Mode Robust. Gunakan foto bertekstur atau pindah ke Mode LSB.';
    setInlineAlert('encode-alert-box', 'error', 'Gambar Polos Ditolak', msg);
    showToast(msg, 'error', 'Mode Robust Tidak Kompatibel');
    return;
  }
  if (state.maxCapacity > 0 && totalBytes > state.maxCapacity && !keyVal) {
    // Unencrypted payload has exact size (no deflate compression), so it definitely will not fit
    const msg = `Pesan (${totalBytes} B) melebihi kapasitas mode ${mode.toUpperCase()} (${state.maxCapacity} B). Ringkas pesan atau ganti mode/gambar.`;
    setInlineAlert('encode-alert-box', 'error', 'Kapasitas Tidak Cukup', msg);
    showToast(msg, 'error', 'Kapasitas Terlampaui');
    return;
  }

  const btn = document.getElementById('btn-run-encode');
  const originalHtml = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="animate-pulse">Memproses Penyisipan...</span>';
  }

  const form = new FormData();
  form.append('image', state.encodeFile);
  form.append('message', message);
  form.append('key', keyVal);
  form.append('mode', mode);

  try {
    const res = await fetch('/api/encode', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok || data.error) {
      const errMsg = data.error || `Permintaan gagal (${res.status}).`;
      setInlineAlert('encode-alert-box', 'error', 'Proses Encode Gagal', errMsg);
      showToast(errMsg, 'error', 'Encode Gagal');
      return;
    }
    clearInlineAlert('encode-alert-box');
    renderEncodeResult(data);
    showToast('Pesan berhasil disisipkan! Stego PNG & Bit Animator siap diperiksa.', 'success', 'Encode Selesai');
  } catch (err) {
    const errMsg = `Kesalahan jaringan: ${err.message}`;
    setInlineAlert('encode-alert-box', 'error', 'Koneksi Gagal', errMsg);
    showToast(errMsg, 'error', 'Koneksi Gagal');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = originalHtml;
    }
    refreshIcons();
  }
}

function renderEncodeResult(data) {
  const metrics = data.metrics || {};
  const mseEl = document.getElementById('metric-mse');
  const psnrEl = document.getElementById('metric-psnr');
  const ssimEl = document.getElementById('metric-ssim');
  if (mseEl) mseEl.textContent = metrics.mse ?? '—';
  if (psnrEl) psnrEl.textContent = Number.isFinite(metrics.psnr) ? metrics.psnr : 'INF';
  if (ssimEl) ssimEl.textContent = metrics.ssim ?? '—';

  const stegoUrl = base64ToObjectUrl(data.stego_image_base64, 'stego');
  const heatmapUrl = base64ToObjectUrl(data.heatmap_image_base64, 'heatmap');
  const dl = document.getElementById('btn-download-stego');
  if (dl) {
    dl.href = stegoUrl;
    dl.classList.remove('hidden');
  }

  const stegoView = document.getElementById('img-stego-view');
  const heatmapView = document.getElementById('img-heatmap-view');
  if (stegoView) stegoView.src = stegoUrl;
  if (heatmapView) heatmapView.src = heatmapUrl;

  const usedMode = data.mode_used || getEncodeMode();
  state.lastStegoFile = base64ToFile(data.stego_image_base64, `stego_${usedMode}.png`, 'image/png');
  state.lastStegoMode = usedMode;
  state.lastStegoKey = document.getElementById('encode-key')?.value || '';
  state.lastEncodeMessage = document.getElementById('encode-message')?.value || '';
  state.lastModifiedPixels = data.modified_pixels_count || 0;
  state.lastModifiedPct = data.modified_ratio_pct || 0;

  const heatmapBtn = document.getElementById('btn-toggle-heatmap');
  const heatmapStats = document.getElementById('heatmap-stats-badge');
  if (heatmapBtn) heatmapBtn.classList.remove('hidden');
  if (heatmapStats) heatmapStats.textContent = `${state.lastModifiedPixels.toLocaleString()} px berubah (${state.lastModifiedPct}%)`;

  const pipeline = document.getElementById('encode-pipeline-bar');
  if (pipeline) pipeline.classList.remove('hidden');

  const badges = document.getElementById('encode-meta-badges');
  if (badges) {
    badges.classList.remove('hidden');
    const keyUsed = Boolean(data.crypto_applied);
    const compressed = Boolean(data.compressed);
    const modeLabel = data.mode_used === 'robust' ? 'ROBUST DCT+RS' : 'PRNG-LSB';
    badges.innerHTML = `
      <span class="px-2.5 py-1 rounded-lg bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">METODE: ${escapeHtml(modeLabel)}</span>
      <span class="px-2.5 py-1 rounded-lg ${keyUsed ? 'bg-emerald-500/10 text-emerald-300 border border-emerald-500/30' : 'bg-slate-900 text-slate-400 border border-slate-700'}">ENKRIPSI AES-GCM: ${keyUsed ? 'AKTIF' : 'NONAKTIF'}</span>
      <span class="px-2.5 py-1 rounded-lg ${compressed ? 'bg-amber-500/10 text-amber-300 border border-amber-500/30' : 'bg-slate-900 text-slate-400 border border-slate-700'}">RINGKAS TEKS (DEFLATE): ${compressed ? 'AKTIF' : 'TIDAK'}</span>
      <span class="px-2.5 py-1 rounded-lg bg-violet-500/10 text-violet-300 border border-violet-500/30">PENGUATAN KUNCI: 600rb&times;</span>
    `;
  }

  state.animTrace = data.animation_trace || null;
  animStop();
  setAnimStage(1);
}

function toggleHeatmapView() {
  state.showingHeatmap = !state.showingHeatmap;
  const slider = document.getElementById('slider-view-wrap');
  const heatmap = document.getElementById('heatmap-view-wrap');
  const btn = document.getElementById('btn-toggle-heatmap');
  if (slider) slider.classList.toggle('hidden', state.showingHeatmap);
  if (heatmap) heatmap.classList.toggle('hidden', !state.showingHeatmap);
  if (btn) {
    const label = btn.querySelector('span');
    if (label) label.textContent = state.showingHeatmap ? 'Kembali ke Slider' : 'Peta Selisih 25x';
    btn.classList.toggle('bg-cyan-500/15', state.showingHeatmap);
  }
}

// ---------------------------------------------------------------------------
//  Comparison Slider Drag
// ---------------------------------------------------------------------------
function initComparisonSlider() {
  const container = document.getElementById('comparison-slider');
  const handle = document.getElementById('slider-handle');
  const clip = document.getElementById('img-cover-clip');
  if (!container || !handle || !clip) return;

  const move = (clientX) => {
    const rect = container.getBoundingClientRect();
    if (!rect.width) return;
    let pct = ((clientX - rect.left) / rect.width) * 100;
    pct = Math.max(0, Math.min(100, pct));
    clip.style.clipPath = `inset(0 ${100 - pct}% 0 0)`;
    handle.style.left = `${pct}%`;
  };

  handle.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    move(e.clientX);
  });
  handle.addEventListener('pointermove', (e) => {
    if (e.buttons || e.pressure) move(e.clientX);
  });
  handle.addEventListener('pointerup', (e) => {
    try { handle.releasePointerCapture(e.pointerId); } catch (_err) {}
  });
  container.addEventListener('click', (e) => {
    if (e.target.closest('#slider-handle')) return;
    move(e.clientX);
  });
}

// ---------------------------------------------------------------------------
//  Bit Insertion Animation Engine (XSS-safe via strict escaping)
// ---------------------------------------------------------------------------
function setAnimStage(n) {
  state.animStage = Math.min(4, Math.max(1, Number(n) || 1));
  for (let i = 1; i <= 4; i++) {
    const tab = document.getElementById(`stage-tab-${i}`);
    if (!tab) continue;
    if (i === state.animStage) {
      tab.className = 'stage-tab py-2 px-1 rounded-xl bg-cyan-500/10 border border-cyan-500/40 text-cyan-300 font-bold transition-all cursor-pointer';
    } else {
      tab.className = 'stage-tab py-2 px-1 rounded-xl bg-slate-950/60 border border-slate-800 text-slate-400 transition-all cursor-pointer';
    }
  }
  renderAnimStage();
}

function renderAnimStage() {
  const c = document.getElementById('anim-stage-container');
  const statusBar = document.getElementById('anim-stage-status');
  const trace = state.animTrace;
  if (!c) return;
  if (!trace) {
    if (statusBar) {
      statusBar.innerHTML = '<span>Status: Menunggu proses Encode</span><span>Klik tahap 1&ndash;4 atau tekan Play</span>';
    }
    c.textContent = 'Jalankan proses Encode di panel kiri untuk melihat animasi & penjelasan proses penyisipan bit.';
    c.className = 'bg-slate-950/90 rounded-xl p-4 border border-slate-800/80 min-h-[180px] flex flex-col justify-center font-mono text-xs text-slate-500 text-center italic';
    return;
  }

  c.className = 'bg-slate-950/90 rounded-xl p-4 border border-slate-800/80 min-h-[180px] flex flex-col justify-center font-mono text-xs';
  const stage = state.animStage;
  const modeTitle = trace.mode === 'robust' ? 'Mode Robust (DCT 8×8 + QIM + RS)' : 'Mode PRNG-LSB Spasial';
  const stageNames = {
    1: 'Tahap 1/4: Konversi Pesan ke Bit Biner',
    2: 'Tahap 2/4: Pengambilan Sampel Media',
    3: 'Tahap 3/4: Modulasi & Penyisipan Bit',
    4: 'Tahap 4/4: Stego Canvas Final',
  };
  if (statusBar) {
    statusBar.innerHTML = `<span class="text-cyan-300 font-semibold">${escapeHtml(stageNames[stage] || '')}</span><span>${escapeHtml(modeTitle)}</span>`;
  }

  if (stage === 1) {
    const bits = trace.sample_bits || [];
    const bitString = bits.map((bit) =>
      `<span class="inline-block ${Number(bit) === 1 ? 'text-cyan-300 font-bold' : 'text-slate-500'}">${Number(bit) & 1}</span>`
    ).join('');
    const sampleText = escapeHtml(trace.sample_text || '');
    const cipherText = escapeHtml(trace.ciphertext_hex || '');
    const totalBytes = trace.payload_bytes_len ? `${trace.payload_bytes_len} byte` : '';
    const totalBits = trace.total_embedded_bits ? `${trace.total_embedded_bits} bit total disisipkan` : '';

    // Build character-to-byte pills for plaintext so beginners see how each char becomes 8 bits
    let charPills = '';
    if (!trace.encrypted && trace.sample_text) {
      const chars = Array.from(trace.sample_text).slice(0, 4);
      charPills = chars.map((ch, idx) => {
        const chunk = bits.slice(idx * 8, (idx + 1) * 8).join('');
        return `<span class="px-2 py-1 rounded-lg bg-slate-900 border border-slate-700 text-[11px]"><span class="text-white font-bold">'${escapeHtml(ch)}'</span> <span class="text-slate-500">=</span> <span class="text-cyan-300">${escapeHtml(chunk || '--------')}</span></span>`;
      }).join('');
    }

    const textLabel = trace.encrypted
      ? `<div class="w-full flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400 bg-slate-900/90 p-2 rounded-lg border border-slate-800"><span>Prefix Amplop Terenkripsi (Hex SGV2):</span><span class="font-mono text-amber-300 break-all">${cipherText.slice(0, 32)}${cipherText.length > 32 ? '…' : ''}</span></div>`
      : `<span class="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-100">“${sampleText}”</span>`;
    const compressedBadge = trace.compressed
      ? '<span class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">DEFLATE Aktif</span>'
      : '';

    c.innerHTML = `
      <div class="space-y-3">
        <div class="bg-cyan-950/25 border border-cyan-500/25 rounded-lg p-2.5 text-[11px] text-slate-300 leading-relaxed">
          <strong class="text-cyan-300">Apa yang terjadi di sini?</strong>
          ${trace.encrypted
            ? 'Pesan terlebih dahulu dikunci dengan <strong class="text-white">AES-256-GCM</strong> (password diperkuat 600.000 kali agar kebal tebakan) menjadi kode acak, lalu dipecah menjadi deretan bit 0 dan 1.'
            : 'Setiap huruf pada pesan diubah menjadi kode byte, lalu dipecah menjadi deretan bit (<strong class="text-cyan-300">1</strong> dan <strong class="text-slate-400">0</strong>). 1 huruf standar = 8 bit.'}
        </div>
        <div class="flex items-center space-x-2 flex-wrap text-xs gap-y-1.5">
          ${textLabel}
          ${trace.encrypted ? '<span class="px-2 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">AES-256-GCM</span>' : ''}
          ${compressedBadge}
          ${totalBytes ? `<span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[10px]">Ukuran: ${escapeHtml(totalBytes)}</span>` : ''}
          ${totalBits ? `<span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[10px]">${escapeHtml(totalBits)}</span>` : ''}
        </div>
        ${charPills ? `<div class="flex flex-wrap gap-1.5">${charPills}</div>` : ''}
        <div class="space-y-1">
          <p class="text-[10px] text-slate-400">Cuplikan Deretan Bit Awal (0 &amp; 1):</p>
          <div class="font-mono text-sm tracking-[0.15em] break-all p-2.5 bg-slate-900 rounded-lg border border-slate-800 max-h-24 overflow-auto">${bitString || '<span class="text-slate-500">(kosong)</span>'}</div>
        </div>
      </div>`;
  } else if (stage === 2) {
    if (trace.mode === 'robust') {
      const dct = trace.dct_preview || {};
      const coeffs = dct.coeffs || [];
      const rows = coeffs.map((coeff) => `
        <div class="grid grid-cols-5 gap-2 items-center text-[10px] py-1 border-b border-slate-800/60">
          <span class="text-slate-400">Blok ${escapeHtml(coeff.block || '')}</span>
          <span class="text-slate-400">Titik ${escapeHtml(coeff.coord || '')}</span>
          <span class="text-slate-500">${escapeHtml(coeff.before)}</span>
          <span class="text-cyan-300">${escapeHtml(coeff.after)}</span>
          <span class="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-center">Bit ${escapeHtml(coeff.bit)}</span>
        </div>`).join('');
      c.innerHTML = `
        <div class="space-y-2.5">
          <div class="bg-emerald-950/25 border border-emerald-500/25 rounded-lg p-2.5 text-[11px] text-slate-300 leading-relaxed">
            <strong class="text-emerald-300">Pratinjau Pola Frekuensi (DCT 8×8):</strong>
            Gambar diubah ke tingkat kecerahan (Y), dibagi menjadi kotak kecil <strong class="text-white">DCT 8×8</strong> piksel, lalu dipilih 3 titik frekuensi menengah agar pesan tetap aman walau gambar dikompresi JPEG namun tidak terlihat oleh mata.
          </div>
          <div class="grid grid-cols-5 gap-2 text-[9px] font-bold text-slate-500 px-1"><span>Kotak</span><span>Posisi (u,v)</span><span>Nilai Asli</span><span>Setelah Diatur</span><span>Target Bit</span></div>
          <div class="bg-slate-900 rounded-lg border border-slate-800 p-2 max-h-40 overflow-auto">${rows || '<p class="text-slate-500 text-[11px]">Tidak ada sampel titik frekuensi.</p>'}</div>
          <p class="text-[10px] text-slate-400">Langkah QIM Δ=${escapeHtml(dct.delta ?? 50)} · Cadangan Anti-Rusak Reed-Solomon (${escapeHtml(dct.rs_nsym ?? 50)} byte) · Penanda diulang ${escapeHtml(dct.header_rep ?? 7)}×</p>
        </div>`;
    } else {
      const pixels = (trace.original_pixels || []).slice(0, 8);
      const rows = pixels.map((pixel) => {
        const bin = String(pixel.binary || '');
        const head7 = escapeHtml(bin.slice(0, 7));
        const lsb = escapeHtml(bin.slice(7));
        const coord = (pixel.row !== undefined && pixel.col !== undefined)
          ? ` (${escapeHtml(pixel.row)},${escapeHtml(pixel.col)})`
          : '';
        return `
          <div class="flex items-center justify-between text-[11px] py-1 border-b border-slate-800/60 gap-2">
            <span class="text-slate-400">Px ${escapeHtml(pixel.pixel)}${coord} · <strong class="text-slate-200">${escapeHtml(pixel.channel)}</strong></span>
            <span class="text-slate-300">Nilai: ${escapeHtml(pixel.value)}</span>
            <span class="font-mono"><span class="text-slate-500">${head7}</span><span class="text-amber-300 font-bold underline">${lsb}</span></span>
          </div>`;
      }).join('');
      c.innerHTML = `
        <div class="space-y-2.5">
          <div class="bg-cyan-950/25 border border-cyan-500/25 rounded-lg p-2.5 text-[11px] text-slate-300 leading-relaxed">
            <strong class="text-cyan-300">Pemilihan Titik Warna (Piksel) Pembawa:</strong>
            Mesin memilih titik piksel secara acak terarah (${trace.keyed_scatter ? '<strong class="text-emerald-300">diacak dengan Stego-Key Anda</strong>' : 'urutan acak standar'}). Perhatikan bit paling kanan yang bergaris bawah &mdash; itulah <strong class="text-amber-300">LSB (bit paling kecil)</strong> yang akan ditumpangi pesan.
          </div>
          <div class="bg-slate-900 rounded-lg border border-slate-800 p-2 max-h-44 overflow-auto">${rows}</div>
        </div>`;
    }
  } else if (stage === 3) {
    if (trace.mode === 'robust') {
      const dct = trace.dct_preview || {};
      const coeffs = dct.coeffs || [];
      const rows = coeffs.map((coeff) => `
        <div class="flex items-center justify-between gap-2 text-[10px] py-1 border-b border-slate-800/60">
          <span class="text-slate-400">Blok ${escapeHtml(coeff.block || '')} · DCT ${escapeHtml(coeff.coord || '')}</span>
          <span class="font-mono text-slate-500">${escapeHtml(coeff.before)} → <span class="text-cyan-300">${escapeHtml(coeff.after)}</span></span>
          <span class="px-1.5 py-0.5 rounded ${Number(coeff.bit) === 1 ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-700 text-slate-300'}">${Number(coeff.bit) === 1 ? 'QIM INDEX 1' : 'QIM INDEX 0'}</span>
        </div>`).join('');
      c.innerHTML = `
        <div class="space-y-2.5">
          <div class="bg-emerald-950/25 border border-emerald-500/25 rounded-lg p-2.5 text-[11px] text-slate-300 leading-relaxed">
            <strong class="text-emerald-300">Perlindungan Anti-Rusak Reed-Solomon + Penyesuaian QIM:</strong>
            Pesan dilindungi data cadangan <strong class="text-violet-300">Reed-Solomon</strong> (mampu memperbaiki bit yang rusak akibat serangan), lalu ditanamkan ke kotak DCT 8×8 menggunakan metode <strong class="text-emerald-300">QIM</strong> (jarak pengelompokan Δ=${escapeHtml(dct.delta ?? 50)}).
          </div>
          <div class="flex flex-wrap gap-2 text-[10px] font-mono">
            <span class="px-2 py-1 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">DCT 8×8 frekuensi tengah</span>
            <span class="px-2 py-1 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">QIM Δ=${escapeHtml(dct.delta ?? 50)}</span>
            <span class="px-2 py-1 rounded bg-violet-500/10 text-violet-300 border border-violet-500/30">Reed-Solomon NSYM=${escapeHtml(dct.rs_nsym ?? 50)}</span>
          </div>
          <div class="bg-slate-900 rounded-lg border border-slate-800 p-2 max-h-36 overflow-auto">${rows}</div>
        </div>`;
    } else {
      const pixels = (trace.modified_pixels || []).slice(0, 8);
      const rows = pixels.map((pixel) => {
        const origBin = String(pixel.orig_binary || '');
        const newBin = String(pixel.binary || '');
        return `
          <div class="flex items-center justify-between text-[11px] py-1 border-b border-slate-800/60 gap-2">
            <span class="text-slate-400">Px ${escapeHtml(pixel.pixel)} · ${escapeHtml(pixel.channel)}</span>
            <span class="text-slate-500 font-mono">${escapeHtml(origBin)} → <span class="text-cyan-300 font-bold">${escapeHtml(newBin)}</span></span>
            <span class="px-1.5 py-0.5 rounded ${pixel.changed ? 'bg-amber-500/15 text-amber-300' : 'bg-slate-800 text-slate-400'}">${pixel.changed ? 'FLIPPED ±1' : 'MATCHED'}</span>
            <span class="px-1.5 py-0.5 rounded ${Number(pixel.embedded_bit) === 1 ? 'bg-cyan-500/20 text-cyan-300' : 'bg-slate-800 text-slate-400'}">bit ${escapeHtml(pixel.embedded_bit)}</span>
          </div>`;
      }).join('');
      c.innerHTML = `
        <div class="space-y-2.5">
          <div class="bg-cyan-950/25 border border-cyan-500/25 rounded-lg p-2.5 text-[11px] text-slate-300 leading-relaxed">
            <strong class="text-cyan-300">Penggantian Bit Terakhir (LSB Flipping):</strong>
            Bit paling kanan diganti bit pesan. Jika bit asli sudah sama (<span class="text-slate-200 font-bold">MATCHED</span>), nilai piksel tidak berubah (0 selisih). Jika berbeda (<span class="text-amber-300 font-bold">FLIPPED ±1</span>), warna hanya bergeser ±1 dari skala 0–255 (~0.4%) sehingga mustahil dibedakan mata.
          </div>
          <div class="bg-slate-900 rounded-lg border border-slate-800 p-2 max-h-40 overflow-auto">${rows}</div>
        </div>`;
    }
  } else if (stage === 4) {
    const stegoImg = document.getElementById('img-stego-view');
    const src = stegoImg && stegoImg.src ? escapeHtml(stegoImg.src) : '';
    const statsInfo = state.lastModifiedPixels
      ? `${state.lastModifiedPixels.toLocaleString()} piksel mengalami penyesuaian halus (${state.lastModifiedPct}% dari total gambar)`
      : 'Seluruh bit pesan telah tertanam rapi';
    c.innerHTML = `
      <div class="space-y-3 text-center">
        <div class="bg-emerald-950/25 border border-emerald-500/25 rounded-lg p-2.5 text-[11px] text-slate-300 leading-relaxed text-left">
          <strong class="text-emerald-300">Stego-Image Selesai Dirakit:</strong>
          Gambar dirakit ulang dengan ${trace.mode === 'robust' ? 'pola frekuensi DCT 8×8 + QIM + cadangan Reed-Solomon' : 'penyisipan acak Mode LSB'}. ${escapeHtml(statsInfo)}. Wajib unduh sebagai <strong class="text-white">PNG utuh</strong> agar pesan tidak rusak.
        </div>
        <div class="flex items-center justify-center space-x-3">
          ${src ? `<img src="${src}" class="h-20 rounded-lg border border-cyan-500/40 shadow-lg shadow-cyan-500/10" alt="Pratinjau Stego">` : ''}
          <span class="text-emerald-400 text-2xl font-bold">✓</span>
        </div>
        <p class="text-emerald-400 text-[11px] font-mono">Kanvas Stego siap &mdash; lanjutkan dengan mengunduh PNG atau klik tombol Uji Langsung di atas.</p>
      </div>`;
  }
  refreshIcons();
}

function animNext() {
  if (!state.animTrace) return;
  setAnimStage(Math.min(4, state.animStage + 1));
}

function animPrev() {
  if (!state.animTrace) return;
  setAnimStage(Math.max(1, state.animStage - 1));
}

function animTogglePlay() {
  if (!state.animTrace) return;
  if (state.animPlaying) {
    animStop();
    return;
  }
  state.animPlaying = true;
  if (state.animStage >= 4) setAnimStage(1);
  const textEl = document.getElementById('anim-play-text');
  if (textEl) textEl.textContent = 'Jeda';
  state.animTimer = setInterval(() => {
    if (state.animStage >= 4) {
      animStop();
      return;
    }
    setAnimStage(state.animStage + 1);
  }, 1800);
}

function animStop() {
  state.animPlaying = false;
  if (state.animTimer) {
    clearInterval(state.animTimer);
    state.animTimer = null;
  }
  const txt = document.getElementById('anim-play-text');
  if (txt) txt.textContent = 'Play';
}

// ---------------------------------------------------------------------------
//  One-Click Cross-Tab Pipeline
// ---------------------------------------------------------------------------
function sendStegoToTab(targetTab) {
  if (!state.lastStegoFile) {
    showToast('Jalankan proses Encode terlebih dahulu sebelum meneruskan ke modul lain.', 'warning');
    return;
  }

  if (targetTab === 'decode') {
    handleDecodeFile(state.lastStegoFile);
    const radio = document.querySelector(`input[name="decode-mode"][value="${state.lastStegoMode}"]`);
    if (radio) radio.checked = true;
    const decodeKeyEl = document.getElementById('decode-key');
    if (decodeKeyEl) decodeKeyEl.value = state.lastStegoKey;
    switchTab('decode');
    showToast('Stego-PNG dimuat ke tab Ekstrak (Decode) beserta mode & Stego-Key.', 'info', 'Pipeline Siap');
  } else if (targetTab === 'bitplanes') {
    state.bitplaneFile = state.lastStegoFile;
    const fileLabel = document.getElementById('bitplane-file-name');
    if (fileLabel) fileLabel.textContent = state.lastStegoFile.name;
    switchTab('bitplanes');
    submitBitplanesFile(state.lastStegoFile);
    showToast('Stego-PNG dikirim ke Bitplane Decomposer.', 'info', 'Pipeline Siap');
  } else if (targetTab === 'robustness') {
    handleAttackFile(state.lastStegoFile);
    const radio = document.querySelector(`input[name="attack-mode"][value="${state.lastStegoMode}"]`);
    if (radio) radio.checked = true;
    const attackKeyEl = document.getElementById('attack-key');
    if (attackKeyEl) attackKeyEl.value = state.lastStegoKey;
    if (state.encodeFile) handleBenchFile(state.encodeFile);
    const benchMsgEl = document.getElementById('bench-message');
    const benchKeyEl = document.getElementById('bench-key');
    if (benchMsgEl && state.lastEncodeMessage) benchMsgEl.value = state.lastEncodeMessage;
    if (benchKeyEl) benchKeyEl.value = state.lastStegoKey;
    switchTab('robustness');
    showToast('Stego-PNG siap diuji di Robustness Lab.', 'info', 'Pipeline Siap');
  }
}

// ---------------------------------------------------------------------------
//  DECODE Submit & Clipboard/Download Helpers
// ---------------------------------------------------------------------------
async function submitDecode() {
  if (!state.decodeFile) {
    const msg = 'Unggah Stego-Image terlebih dahulu sebelum melakukan ekstraksi.';
    setInlineAlert('decode-alert-box', 'warning', 'Gambar Belum Dipilih', msg);
    showToast(msg, 'warning', 'Stego-Image Kosong');
    return;
  }
  const modeInput = document.querySelector('input[name="decode-mode"]:checked');
  const mode = modeInput ? modeInput.value : 'lsb';

  const form = new FormData();
  form.append('image', state.decodeFile);
  form.append('key', document.getElementById('decode-key')?.value || '');
  form.append('mode', mode);

  const box = document.getElementById('decode-result-box');
  const out = document.getElementById('decode-message-output');
  const modeBadge = document.getElementById('decode-mode-badge');
  const authBadge = document.getElementById('decode-auth-badge');
  const eccBadge = document.getElementById('decode-ecc-badge');
  const btn = document.getElementById('btn-run-decode');

  if (out) out.textContent = 'Mengekstrak pesan...';
  if (btn) btn.disabled = true;

  try {
    const res = await fetch('/api/decode', { method: 'POST', body: form });
    const data = await res.json();
    if (box) box.classList.remove('hidden');

    if (!res.ok || data.status === 'fail' || (data.error && !data.extracted_message)) {
      state.lastDecodedText = '';
      const errMsg = data.error || 'Ekstraksi gagal. Pastikan gambar berformat PNG asli dan Stego-Key benar.';
      setInlineAlert('decode-alert-box', 'error', 'Ekstraksi Pesan Gagal', errMsg);
      if (out) {
        out.textContent = errMsg;
        out.classList.remove('text-cyan-300');
        out.classList.add('text-rose-400');
      }
      if (modeBadge) {
        modeBadge.textContent = (data.mode_used || mode).toUpperCase();
        modeBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700';
      }
      if (authBadge) {
        authBadge.textContent = data.encrypted ? 'KEY / TAG ERROR' : 'TIDAK TERVERIFIKASI';
        authBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
      }
      if (eccBadge) {
        eccBadge.textContent = 'FAILED';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-400 border border-rose-500/30';
      }
      showToast(errMsg, 'error', 'Decode Gagal');
      return;
    }

    clearInlineAlert('decode-alert-box');
    const msg = data.extracted_message || '';
    state.lastDecodedText = msg;
    if (out) {
      out.classList.remove('text-rose-400');
      out.classList.add('text-cyan-300');
      out.textContent = msg || '(pesan kosong)';
    }

    const usedMode = data.mode_used || mode;
    if (modeBadge) {
      modeBadge.textContent = `${usedMode.toUpperCase()}${data.auto_switched ? ' (AUTO)' : ''}`;
      modeBadge.className = data.auto_switched
        ? 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40'
        : 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/35';
    }
    if (authBadge) {
      authBadge.textContent = data.encrypted ? 'AES-256-GCM VERIFIED' : 'TANPA ENKRIPSI';
      authBadge.className = data.encrypted
        ? 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
        : 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700';
    }
    if (eccBadge) {
      const stats = data.ecc_stats || {};
      if (usedMode === 'lsb') {
        eccBadge.textContent = 'CRC-8 HEADER OK';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
      } else if (data.ecc_success) {
        const corr = stats.corrected || 0;
        eccBadge.textContent = corr > 0 ? `ECC OK (${corr} DIPERBAIKI)` : 'ECC OK';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
      } else {
        eccBadge.textContent = 'ECC RESIDUAL ERRORS';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-400 border border-amber-500/30';
      }
    }
    showToast('Pesan tersembunyi berhasil diekstrak dan diverifikasi.', 'success', 'Decode Selesai');
  } catch (err) {
    if (box) box.classList.remove('hidden');
    if (out) out.textContent = `Kesalahan jaringan: ${err.message}`;
    setInlineAlert('decode-alert-box', 'error', 'Koneksi Gagal', err.message);
    showToast(`Kesalahan jaringan: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function copyDecodedText() {
  if (!state.lastDecodedText) {
    showToast('Belum ada teks hasil dekode untuk disalin.', 'warning');
    return;
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(state.lastDecodedText);
      showToast('Teks hasil dekode berhasil disalin ke clipboard.', 'success', 'Tersalin');
      return;
    }
  } catch (_err) {
    // Fallback below
  }
  showToast('Clipboard API tidak tersedia; pilih teks di dalam kotak secara manual.', 'info');
}

function saveDecodedText() {
  if (!state.lastDecodedText) {
    showToast('Belum ada teks hasil dekode untuk disimpan.', 'warning');
    return;
  }
  const blob = new Blob([state.lastDecodedText], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'decoded_payload.txt';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------------------------------------------------------------------------
//  BITPLANES Submit, Lightbox Zoom Modal & Channel Switcher
// ---------------------------------------------------------------------------
function openBitplaneModal(index) {
  const modal = document.getElementById('bitplane-modal');
  const titleEl = document.getElementById('bitplane-modal-title');
  const descEl = document.getElementById('bitplane-modal-desc');
  const imgEl = document.getElementById('bitplane-modal-img');
  const dlEl = document.getElementById('bitplane-modal-download');
  const b64 = state.bitplanePlanes[index];
  if (!modal || !b64) return;

  const meta = BITPLANE_META[index] || { label: `Bit ${index}`, tag: '', desc: '' };
  const chLabel = (state.bitplaneChannel || 'luma').toUpperCase();
  if (titleEl) titleEl.textContent = `${meta.label} — Kanal ${chLabel}`;
  if (descEl) descEl.textContent = meta.desc;
  const dataSrc = `data:image/png;base64,${b64}`;
  if (imgEl) imgEl.src = dataSrc;
  if (dlEl) {
    dlEl.href = dataSrc;
    dlEl.download = `bitplane_${index}_${state.bitplaneChannel}.png`;
  }
  modal.classList.remove('hidden');
}

function closeBitplaneModal() {
  const modal = document.getElementById('bitplane-modal');
  if (modal) modal.classList.add('hidden');
}

async function submitBitplanesFile(file) {
  if (!file) return;
  clearInlineAlert('bitplane-alert-box');
  if (!validateImageFileBeforeRead(file, 'bitplane-alert-box', 'Gambar Bitplane')) {
    return;
  }

  state.bitplaneFile = file;
  const nameEl = document.getElementById('bitplane-file-name');
  if (nameEl) nameEl.textContent = `${file.name} (${formatBytes(file.size)})`;

  const grid = document.getElementById('bitplanes-grid');
  const channelSelect = document.getElementById('bitplane-channel');
  const channel = channelSelect ? channelSelect.value : 'luma';
  state.bitplaneChannel = channel;

  if (grid) {
    grid.querySelectorAll('.bitplane-placeholder').forEach((p) => {
      const inner = p.querySelector('div:last-child');
      if (inner) inner.textContent = 'Memproses...';
    });
  }

  const resetBitplanePlaceholders = (label = 'Belum Ada Gambar') => {
    if (!grid) return;
    grid.querySelectorAll('.bitplane-placeholder').forEach((p) => {
      const inner = p.querySelector('div:last-child');
      if (inner) inner.textContent = label;
    });
  };

  const form = new FormData();
  form.append('image', file);
  form.append('channel', channel);

  try {
    const res = await fetch('/api/bitplanes', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok || data.error) {
      const errMsg = data.error || 'Dekomposisi bitplane gagal.';
      resetBitplanePlaceholders('Gagal');
      if (/exceed safety limit|8,000,000 pixels/i.test(errMsg)) {
        showOversizedResizeAlert('bitplane-alert-box', file, 0, 0, submitBitplanesFile);
      } else {
        setInlineAlert('bitplane-alert-box', 'error', 'Gagal Memecah Bitplane', errMsg);
      }
      showToast(errMsg, 'error', 'Bitplane Error');
      return;
    }
    state.bitplanePlanes = data.bitplanes || [];
    renderBitplanes(state.bitplanePlanes, data.channel || channel);
  } catch (err) {
    resetBitplanePlaceholders('Error');
    setInlineAlert('bitplane-alert-box', 'error', 'Kesalahan Jaringan', err.message);
    showToast(`Kesalahan jaringan: ${err.message}`, 'error');
  }
}

function renderBitplanes(planes, channel = 'luma') {
  const grid = document.getElementById('bitplanes-grid');
  if (!grid) return;

  grid.innerHTML = planes.map((b64, idx) => {
    const meta = BITPLANE_META[idx] || { label: `Bit ${idx}`, tag: '' };
    const highlight = idx === 0 || idx === 7;
    const labelColor = highlight ? 'text-cyan-400' : 'text-slate-300';
    return `
      <button type="button" data-plane-idx="${idx}" class="text-left p-3 bg-slate-950/60 rounded-xl border border-slate-800 hover:border-cyan-400/60 transition-all group cursor-pointer focus:outline-none">
        <div class="flex justify-between items-center text-[11px] font-mono mb-1.5">
          <span class="${labelColor} font-bold">${escapeHtml(meta.label)}</span>
          <span class="text-[9px] text-slate-500 group-hover:text-cyan-300">${escapeHtml(channel.toUpperCase())}</span>
        </div>
        <img src="data:image/png;base64,${b64}" class="w-full aspect-square rounded-lg bg-slate-900 object-contain border border-slate-800/80 group-hover:scale-[1.02] transition-transform" alt="${escapeHtml(meta.label)}">
        <p class="text-[10px] font-mono text-slate-500 mt-1.5 truncate">${escapeHtml(meta.tag)} · Klik untuk perbesar</p>
      </button>`;
  }).join('');

  grid.querySelectorAll('[data-plane-idx]').forEach((card) => {
    card.addEventListener('click', () => {
      const idx = Number(card.getAttribute('data-plane-idx'));
      openBitplaneModal(idx);
    });
  });
}

// ---------------------------------------------------------------------------
//  ATTACK Submit (Single Target) & Head-to-Head Benchmark
// ---------------------------------------------------------------------------
async function submitAttack() {
  if (!state.attackFile) {
    const msg = 'Pilih Target Stego-Image terlebih dahulu sebelum menjalankan serangan.';
    setInlineAlert('attack-alert-box', 'warning', 'Target Belum Dipilih', msg);
    showToast(msg, 'warning', 'Target Kosong');
    return;
  }
  const type = document.getElementById('attack-type').value;
  const modeEl = document.querySelector('input[name="attack-mode"]:checked');
  const mode = modeEl ? modeEl.value : 'lsb';
  const rawIntensity = parseFloat(document.getElementById('attack-intensity').value);
  if (!Number.isFinite(rawIntensity)) {
    showToast('Intensitas serangan harus berupa angka yang valid.', 'error', 'Intensitas Tidak Valid');
    return;
  }
  const intensity = getAttackConfig(type).toEngine(rawIntensity);

  clearInlineAlert('attack-alert-box');
  const form = new FormData();
  form.append('image', state.attackFile);
  form.append('attack_type', type);
  form.append('intensity', intensity);
  form.append('mode', mode);
  form.append('key', document.getElementById('attack-key')?.value || '');

  const statusEl = document.getElementById('attack-recovery-status');
  const outEl = document.getElementById('attack-message-output');
  const eccEl = document.getElementById('attack-ecc-summary');
  const btn = document.getElementById('btn-run-attack');
  if (statusEl) {
    statusEl.textContent = 'Menyerang...';
    statusEl.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700';
  }
  if (outEl) {
    outEl.classList.remove('text-rose-400', 'text-slate-200');
    outEl.classList.add('text-slate-400');
    outEl.textContent = 'Menjalankan simulasi distorsi & menguji pemulihan pesan...';
  }
  if (eccEl) eccEl.textContent = '';
  if (btn) btn.disabled = true;

  const showAttackRequestError = (errMsg) => {
    setInlineAlert('attack-alert-box', 'error', 'Simulasi Serangan Gagal', errMsg);
    if (statusEl) {
      statusEl.textContent = 'ERROR';
      statusEl.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-400 border border-rose-500/30';
    }
    if (outEl) {
      outEl.classList.remove('text-slate-200', 'text-slate-400');
      outEl.classList.add('text-rose-400');
      outEl.textContent = `⚠ ${errMsg}`;
    }
  };

  try {
    const res = await fetch('/api/attack', { method: 'POST', body: form });
    const data = await res.json();
    // A recovery failure is a *valid* experiment result (HTTP 200 + decode_status
    // "fail"), so it must still render the attacked image and metrics. Only a
    // genuine transport/validation failure (non-2xx) is treated as an error here.
    if (!res.ok || !data.attacked_image_base64) {
      const errMsg = data.error || 'Simulasi serangan gagal.';
      showAttackRequestError(errMsg);
      showToast(errMsg, 'error', 'Attack Error');
      return;
    }
    if (data.pre_attack_valid === false && data.pre_attack_error) {
      setInlineAlert('attack-alert-box', 'warning', 'Baseline Stego-PNG Bermasalah', data.pre_attack_error);
    }
    renderAttackResult(data, mode);
    if (data.decode_status === 'fail') {
      showToast(data.pre_attack_error || data.error || 'Pesan tidak dapat dipulihkan setelah serangan ini.', 'warning', 'Pemulihan Gagal');
    }
  } catch (err) {
    showAttackRequestError(`Kesalahan jaringan: ${err.message}`);
    showToast(`Kesalahan jaringan: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderAttackResult(data, mode) {
  const img = document.getElementById('attacked-preview-img');
  const placeholder = document.getElementById('attacked-placeholder');
  if (img) {
    img.src = base64ToObjectUrl(data.attacked_image_base64, 'attacked');
    img.classList.remove('hidden');
  }
  if (placeholder) placeholder.classList.add('hidden');

  const metrics = data.attack_metrics || {};
  const mseEl = document.getElementById('attack-metric-mse');
  const psnrEl = document.getElementById('attack-metric-psnr');
  const ssimEl = document.getElementById('attack-metric-ssim');
  const berEl = document.getElementById('attack-metric-ber');
  const chBerEl = document.getElementById('attack-channel-ber');
  const eccEl = document.getElementById('attack-ecc-summary');

  if (mseEl) mseEl.textContent = metrics.mse ?? '—';
  if (psnrEl) psnrEl.textContent = Number.isFinite(metrics.psnr) ? metrics.psnr : 'INF';
  if (ssimEl) ssimEl.textContent = metrics.ssim ?? '—';
  if (berEl) berEl.textContent = data.ber !== undefined ? `${(data.ber * 100).toFixed(2)}%` : '0.00%';
  if (chBerEl) {
    const cBer = data.channel_ber !== undefined ? `${(data.channel_ber * 100).toFixed(2)}%` : '0.00%';
    chBerEl.textContent = data.channel_total_bits
      ? `${cBer} (${data.channel_bit_errors}/${data.channel_total_bits})`
      : cBer;
  }

  const bitDmgVal = data.bit_damage_pct !== undefined
    ? Number(data.bit_damage_pct)
    : (data.channel_total_bits ? Number(data.channel_ber || 0) * 100 : Number(data.ber || 0) * 100);
  const visualDmgVal = data.image_damage_pct !== undefined
    ? Number(data.image_damage_pct)
    : (Number.isFinite(Number(metrics.ssim)) ? Math.max(0, (1 - Number(metrics.ssim)) * 100) : 0);
  const pxChgVal = data.pixel_changed_pct !== undefined ? Number(data.pixel_changed_pct) : null;

  const bitDmgEl = document.getElementById('attack-bit-damage-pct');
  const visDmgEl = document.getElementById('attack-visual-damage-pct');
  const pxChgEl = document.getElementById('attack-pixel-changed-pct');
  if (bitDmgEl) bitDmgEl.textContent = `${bitDmgVal.toFixed(2)}%`;
  if (visDmgEl) visDmgEl.textContent = `${visualDmgVal.toFixed(2)}%`;
  if (pxChgEl) pxChgEl.textContent = pxChgVal !== null ? `${pxChgVal.toFixed(2)}%` : '—';

  if (eccEl) {
    const stats = data.ecc_stats || {};
    const autoNote = data.auto_switched ? ` (Auto-deteksi: ${(data.mode_used || mode).toUpperCase()})` : '';
    eccEl.textContent = (data.mode_used === 'robust'
      ? (data.ecc_success
        ? `Reed-Solomon: ${stats.corrected || 0} byte rusak berhasil diperbaiki`
        : 'Batas perbaikan Reed-Solomon terlampaui')
      : 'Mode LSB (tanpa fitur perbaikan otomatis)') + autoNote;
  }

  const out = document.getElementById('attack-message-output');
  const status = document.getElementById('attack-recovery-status');
  const ok = data.decode_status === 'success' && Boolean(data.recovered_message);

  if (ok) {
    if (out) {
      out.classList.remove('text-rose-400', 'text-slate-400');
      out.classList.add('text-slate-200');
      out.textContent = data.recovered_message;
    }
    if (status) {
      const usedMode = data.mode_used || mode;
      const autoBadge = data.auto_switched ? ' (AUTO)' : '';
      status.textContent = (usedMode === 'robust' ? 'ROBUST RECOVERY OK' : 'RECOVERED') + autoBadge;
      status.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
    }
  } else {
    if (out) {
      out.classList.remove('text-slate-200', 'text-slate-400');
      out.classList.add('text-rose-400');
      out.textContent = `⚠ ${data.error || 'Pesan tidak dapat dipulihkan setelah serangan ini (payload rusak).'}`;
    }
    if (status) {
      status.textContent = 'RECOVERY FAILED';
      status.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-400 border border-rose-500/30';
    }
  }
}

async function submitBenchmark() {
  if (!state.benchFile) {
    const msg = 'Pilih Cover Image untuk Arena Adu Langsung terlebih dahulu.';
    setInlineAlert('attack-alert-box', 'warning', 'Cover Arena Kosong', msg);
    showToast(msg, 'warning', 'Cover Belum Dipilih');
    return;
  }
  const message = document.getElementById('bench-message')?.value || '';
  if (!message) {
    const msg = 'Masukkan Pesan Uji Tersinkron untuk Arena terlebih dahulu.';
    setInlineAlert('attack-alert-box', 'warning', 'Pesan Uji Kosong', msg);
    showToast(msg, 'warning', 'Pesan Kosong');
    return;
  }
  if (!validateBenchPayloadBudget()) {
    showToast('Periksa peringatan kapasitas atau jenis gambar di Arena sebelum memulai.', 'warning', 'Validasi Arena');
    return;
  }

  const type = document.getElementById('attack-type').value;
  const rawIntensity = parseFloat(document.getElementById('attack-intensity').value);
  if (!Number.isFinite(rawIntensity)) {
    showToast('Intensitas serangan harus berupa angka yang valid.', 'error', 'Intensitas Tidak Valid');
    return;
  }
  const intensity = getAttackConfig(type).toEngine(rawIntensity);
  const key = document.getElementById('bench-key')?.value || '';

  const form = new FormData();
  form.append('image', state.benchFile);
  form.append('message', message);
  form.append('attack_type', type);
  form.append('intensity', intensity);
  form.append('key', key);

  const btn = document.getElementById('btn-run-benchmark');
  const origHtml = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="animate-pulse">Menguji LSB vs Robust...</span>';
  }

  try {
    const res = await fetch('/api/attack/benchmark', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok || data.error) {
      const errMsg = data.error || 'Benchmark Arena gagal dijalankan.';
      setInlineAlert('attack-alert-box', 'error', 'Arena Gagal Dijalankan', errMsg);
      showToast(errMsg, 'error', 'Benchmark Error');
      return;
    }
    clearInlineAlert('attack-alert-box');
    renderBenchmarkResult(data);
    showToast('Arena Adu Langsung LSB vs Robust selesai.', 'success', 'Arena Selesai');
  } catch (err) {
    setInlineAlert('attack-alert-box', 'error', 'Kesalahan Jaringan', err.message);
    showToast(`Kesalahan jaringan: ${err.message}`, 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = origHtml;
    }
    refreshIcons();
  }
}

function renderBenchmarkResult(data) {
  const placeholder = document.getElementById('bench-empty-placeholder');
  const grid = document.getElementById('bench-cards-grid');
  const verdict = document.getElementById('bench-verdict-banner');
  if (placeholder) placeholder.classList.add('hidden');
  if (grid) grid.classList.remove('hidden');

  const lsb = data.lsb || {};
  const rob = data.robust || {};

  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  const fmtPsnr = (v) => (Number.isFinite(v) ? `${v} dB` : 'INF dB');

  const lsbImg = document.getElementById('bench-lsb-img');
  const robImg = document.getElementById('bench-robust-img');
  if (lsbImg && lsb.attacked_image_base64) lsbImg.src = base64ToObjectUrl(lsb.attacked_image_base64, 'benchLsb');
  if (robImg && rob.attacked_image_base64) robImg.src = base64ToObjectUrl(rob.attacked_image_base64, 'benchRobust');

  setText('bench-lsb-enc-psnr', fmtPsnr(lsb.encode_metrics?.psnr));
  setText('bench-lsb-att-psnr', fmtPsnr(lsb.attack_metrics?.psnr));
  setText('bench-lsb-channel-ber', `${((lsb.channel_ber || 0) * 100).toFixed(2)}%`);
  setText('bench-lsb-ber', `${((lsb.ber || 0) * 100).toFixed(2)}%`);

  setText('bench-robust-enc-psnr', fmtPsnr(rob.encode_metrics?.psnr));
  setText('bench-robust-att-psnr', fmtPsnr(rob.attack_metrics?.psnr));
  setText('bench-robust-channel-ber', `${((rob.channel_ber || 0) * 100).toFixed(2)}%`);
  setText('bench-robust-ber', `${((rob.ber || 0) * 100).toFixed(2)}%`);

  const lsbOk = lsb.decode_status === 'success';
  const robOk = rob.decode_status === 'success';

  const lsbStatusEl = document.getElementById('bench-lsb-status');
  const robStatusEl = document.getElementById('bench-robust-status');
  if (lsbStatusEl) {
    lsbStatusEl.textContent = lsbOk ? 'SELAMAT (SURVIVED)' : 'HANCUR (DESTROYED)';
    lsbStatusEl.className = lsbOk
      ? 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
      : 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
  }
  if (robStatusEl) {
    robStatusEl.textContent = robOk ? 'SELAMAT (SURVIVED)' : 'HANCUR (DESTROYED)';
    robStatusEl.className = robOk
      ? 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
      : 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
  }

  const lsbOut = document.getElementById('bench-lsb-output');
  const robOut = document.getElementById('bench-robust-output');
  if (lsbOut) {
    lsbOut.textContent = lsbOk ? lsb.recovered_message : `✖ ${lsb.error || 'Payload rusak oleh serangan'}`;
    lsbOut.className = `p-2.5 bg-slate-900 rounded-xl border border-slate-800 text-[11px] font-mono break-all min-h-[44px] ${lsbOk ? 'text-emerald-300' : 'text-rose-400'}`;
  }
  if (robOut) {
    robOut.textContent = robOk ? rob.recovered_message : `✖ ${rob.error || 'Payload rusak oleh serangan'}`;
    robOut.className = `p-2.5 bg-slate-900 rounded-xl border border-slate-800 text-[11px] font-mono break-all min-h-[44px] ${robOk ? 'text-emerald-300' : 'text-rose-400'}`;
  }

  const robEcc = rob.ecc_stats || {};
  setText(
    'bench-robust-ecc',
    rob.ecc_success
      ? `Reed-Solomon: ${robEcc.corrected || 0} byte rusak diperbaiki (Sisa rusak: 0)`
      : 'Reed-Solomon: Batas perbaikan otomatis terlampaui'
  );

  if (verdict) {
    verdict.classList.remove('hidden');
    if (robOk && !lsbOk) {
      verdict.className = 'p-3.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 text-xs font-mono';
      verdict.textContent = `WINNER: Robust DCT+QIM+RS! Mode LSB gagal (${((lsb.channel_ber || 0) * 100).toFixed(1)}% bit awal rusak), sedangkan Mode Robust pulih 100% utuh.`;
    } else if (robOk && lsbOk) {
      verdict.className = 'p-3.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-xs font-mono';
      verdict.textContent = 'KEDUANYA SELAMAT: Gangguan cukup ringan sehingga Mode LSB maupun Mode Robust sama-sama berhasil pulih.';
    } else if (!robOk && lsbOk) {
      verdict.className = 'p-3.5 rounded-xl border border-amber-500/40 bg-amber-500/10 text-amber-300 text-xs font-mono';
      verdict.textContent = 'Mode LSB bertahan pada gangguan ini sementara susunan kotak DCT 8×8 ikut bergeser.';
    } else {
      verdict.className = 'p-3.5 rounded-xl border border-rose-500/40 bg-rose-500/10 text-rose-300 text-xs font-mono';
      verdict.textContent = 'GANGGUAN TERLALU BERAT: Baik Mode LSB maupun Mode Robust melampaui batas toleransi pemulihan.';
    }
  }
}

// ---------------------------------------------------------------------------
//  Auto Stress-Test Suite (Multi-Attack Survivability Scorecard)
// ---------------------------------------------------------------------------
const STRESS_SUITE_PRESETS = {
  quick: [
    { category: 'Kompresi', type: 'jpeg', intensity: 75, pointLabel: 'Q=75', familyName: 'JPEG Quality', label: 'JPEG Quality (Q=75)' },
    { category: 'Kompresi', type: 'jpeg', intensity: 55, pointLabel: 'Q=55', familyName: 'JPEG Quality', label: 'JPEG Quality (Q=55)' },
    { category: 'Pencahayaan', type: 'brightness', intensity: 10, pointLabel: '+10', familyName: 'Brightness', label: 'Brightness (+10)' },
    { category: 'Filtering', type: 'gaussian_blur', intensity: 0.5, pointLabel: 'σ=0.5', familyName: 'Gaussian Blur', label: 'Gaussian Blur (σ=0.5)' },
    { category: 'Derau', type: 'gaussian_noise', intensity: 4, pointLabel: 'σ=4', familyName: 'Gaussian Noise', label: 'Gaussian Noise (σ=4)' },
    { category: 'Geometris', type: 'rotate', intensity: 2, pointLabel: '2°', familyName: 'Rotasi', label: 'Rotasi Geometrik (2°)' },
  ],
  threshold: [
    { category: 'Kompresi', type: 'jpeg', intensity: 85, pointLabel: 'Q=85', familyName: 'JPEG Quality', label: 'JPEG Quality (Ringan)' },
    { category: 'Kompresi', type: 'jpeg', intensity: 60, pointLabel: 'Q=60', familyName: 'JPEG Quality', label: 'JPEG Quality (Sedang)' },
    { category: 'Kompresi', type: 'jpeg', intensity: 35, pointLabel: 'Q=35', familyName: 'JPEG Quality', label: 'JPEG Quality (Berat)' },
    { category: 'Filtering', type: 'gaussian_blur', intensity: 0.35, pointLabel: 'σ=0.35', familyName: 'Gaussian Blur', label: 'Gaussian Blur (Ringan)' },
    { category: 'Filtering', type: 'gaussian_blur', intensity: 0.6, pointLabel: 'σ=0.60', familyName: 'Gaussian Blur', label: 'Gaussian Blur (Sedang)' },
    { category: 'Filtering', type: 'gaussian_blur', intensity: 0.9, pointLabel: 'σ=0.90', familyName: 'Gaussian Blur', label: 'Gaussian Blur (Berat)' },
    { category: 'Derau', type: 'gaussian_noise', intensity: 3, pointLabel: 'σ=3', familyName: 'Gaussian Noise', label: 'Gaussian Noise (Ringan)' },
    { category: 'Derau', type: 'gaussian_noise', intensity: 7, pointLabel: 'σ=7', familyName: 'Gaussian Noise', label: 'Gaussian Noise (Sedang)' },
    { category: 'Derau', type: 'gaussian_noise', intensity: 12, pointLabel: 'σ=12', familyName: 'Gaussian Noise', label: 'Gaussian Noise (Berat)' },
    { category: 'Pencahayaan', type: 'contrast', intensity: 1.04, pointLabel: '1.04x', familyName: 'Contrast', label: 'Contrast (Ringan)' },
    { category: 'Pencahayaan', type: 'contrast', intensity: 1.15, pointLabel: '1.15x', familyName: 'Contrast', label: 'Contrast (Sedang)' },
    { category: 'Pencahayaan', type: 'contrast', intensity: 1.35, pointLabel: '1.35x', familyName: 'Contrast', label: 'Contrast (Berat)' },
    { category: 'Filtering', type: 'sharpen', intensity: 0.25, pointLabel: '0.25', familyName: 'Unsharp Sharpen', label: 'Unsharp Sharpen (Ringan)' },
    { category: 'Filtering', type: 'sharpen', intensity: 0.5, pointLabel: '0.50', familyName: 'Unsharp Sharpen', label: 'Unsharp Sharpen (Sedang)' },
    { category: 'Filtering', type: 'sharpen', intensity: 0.9, pointLabel: '0.90', familyName: 'Unsharp Sharpen', label: 'Unsharp Sharpen (Berat)' },
  ],
  full: [
    { category: 'Kompresi', type: 'jpeg', intensity: 75, pointLabel: 'Q=75', familyName: 'JPEG Quality', label: 'JPEG Quality (Q=75)' },
    { category: 'Kompresi', type: 'jpeg', intensity: 55, pointLabel: 'Q=55', familyName: 'JPEG Quality', label: 'JPEG Quality (Q=55)' },
    { category: 'Pencahayaan', type: 'brightness', intensity: 10, pointLabel: '+10', familyName: 'Brightness', label: 'Brightness (+10)' },
    { category: 'Pencahayaan', type: 'contrast', intensity: 1.2, pointLabel: '1.20x', familyName: 'Contrast', label: 'Contrast (1.20x)' },
    { category: 'Filtering', type: 'gaussian_blur', intensity: 0.5, pointLabel: 'σ=0.5', familyName: 'Gaussian Blur', label: 'Gaussian Blur (σ=0.5)' },
    { category: 'Filtering', type: 'sharpen', intensity: 0.3, pointLabel: '0.30', familyName: 'Unsharp Sharpen', label: 'Unsharp Sharpen (0.30)' },
    { category: 'Filtering', type: 'median_blur', intensity: 3, pointLabel: '3×3 px', familyName: 'Median Blur', label: 'Median Blur (3×3 px)' },
    { category: 'Derau', type: 'gaussian_noise', intensity: 5, pointLabel: 'σ=5', familyName: 'Gaussian Noise', label: 'Gaussian Noise (σ=5)' },
    { category: 'Derau', type: 'speckle', intensity: 0.002, pointLabel: '0.002', familyName: 'Speckle Noise', label: 'Speckle Noise (var=0.002)' },
    { category: 'Derau', type: 'noise', intensity: 0.002, pointLabel: '0.2%', familyName: 'Salt & Pepper', label: 'Salt & Pepper (0.2%)' },
    { category: 'Geometris', type: 'resize', intensity: 0.95, pointLabel: '95%', familyName: 'Resize', label: 'Resize (95% lalu 100%)' },
    { category: 'Geometris', type: 'rotate', intensity: 2, pointLabel: '2°', familyName: 'Rotasi', label: 'Rotasi Geometrik (2°)' },
  ],
};

const SUITE_ERROR_MAP = {
  'Reed-Solomon ECC recovery failed (residual byte errors remain).': 'Perbaikan otomatis Reed-Solomon gagal (terlalu banyak bagian pesan yang rusak).',
  'Payload header destroyed by attack.': 'Penanda pembuka pesan hancur oleh serangan sehingga posisi/panjang pesan tidak terbaca.',
  'Extracted payload corrupted by attack.': 'Isi pesan rusak akibat serangan.',
  'Payload recovery failed after attack.': 'Pesan gagal dibaca kembali setelah serangan.',
};

function formatSuiteErrorNote(errMsg) {
  if (!errMsg) return 'Payload rusak oleh serangan.';
  return SUITE_ERROR_MAP[errMsg] || errMsg;
}

function getSuitePresetKey() {
  const checked = document.querySelector('input[name="suite-preset"]:checked');
  const val = checked ? checked.value : 'quick';
  return STRESS_SUITE_PRESETS[val] ? val : 'quick';
}

function stopStressSuite() {
  if (state.suiteAbortController && typeof state.suiteAbortController.abort === 'function') {
    state.suiteAbortController.abort();
  }
  state.suiteRunning = false;
}

function renderStressSuiteRow(item) {
  const tbody = document.getElementById('suite-results-body');
  if (!tbody) return;

  let badgeCls = 'bg-rose-500/20 text-rose-300 border-rose-500/40';
  let statusText = 'HANCUR';
  if (item.ok) {
    badgeCls = 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
    statusText = 'SELAMAT';
  } else if (item.transportError) {
    badgeCls = 'bg-slate-800 text-slate-300 border-slate-700';
    statusText = 'ERROR';
  }

  const bitDmgStr = `${Number(item.bitDamagePct || 0).toFixed(2)}%`;
  const bitDetail = item.bitTotal ? ` (${item.bitErrors}/${item.bitTotal})` : '';
  const visDmgStr = `${Number(item.imageDamagePct || 0).toFixed(2)}%`;
  const pxVal = item.pixelChangedPct !== null && item.pixelChangedPct !== undefined
    ? Number(item.pixelChangedPct)
    : null;
  const pxDetail = pxVal !== null && Number.isFinite(pxVal)
    ? `px ${pxVal > 0 && pxVal < 1 ? pxVal.toFixed(2) : pxVal.toFixed(0)}%`
    : '';
  const psnr = Number.isFinite(item.psnr) ? `${item.psnr} dB` : 'INF dB';
  const ssim = item.ssim !== undefined && item.ssim !== null ? item.ssim : '—';

  const rowHtml = `
    <tr class="hover:bg-slate-900/40 transition-colors">
      <td class="py-2.5 px-3">
        <span class="text-[10px] text-slate-500 block">${escapeHtml(item.category)}</span>
        <span class="text-slate-200 font-semibold">${escapeHtml(item.label)}</span>
      </td>
      <td class="py-2.5 px-3">
        <span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold text-[10px]">${escapeHtml(item.pointLabel || String(item.intensity ?? '—'))}</span>
      </td>
      <td class="py-2.5 px-3">
        <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${badgeCls}">${escapeHtml(statusText)}</span>
      </td>
      <td class="py-2.5 px-3">
        <span class="text-indigo-300 font-bold block">${escapeHtml(bitDmgStr)}</span>
        ${bitDetail ? `<span class="text-[9px] text-slate-500 block">${escapeHtml(bitDetail.trim())}</span>` : ''}
      </td>
      <td class="py-2.5 px-3">
        <span class="text-amber-300 font-bold block">${escapeHtml(visDmgStr)}</span>
        ${pxDetail ? `<span class="text-[9px] text-slate-500 block">${escapeHtml(pxDetail)}</span>` : ''}
      </td>
      <td class="py-2.5 px-3 text-slate-300">${escapeHtml(item.eccText)}</td>
      <td class="py-2.5 px-3 text-cyan-300">${escapeHtml(psnr)} <span class="text-slate-500">/ ${escapeHtml(String(ssim))}</span></td>
      <td class="py-2.5 px-3 max-w-[200px] truncate ${item.ok ? 'text-emerald-300' : 'text-rose-400'}" title="${escapeHtml(item.note)}">${escapeHtml(item.note)}</td>
    </tr>
  `;
  tbody.innerHTML += rowHtml;
}

function renderStressSuiteSummary(results, mode, totalPlanned, aborted = false, autoSwitchedFrom = null) {
  const scorecard = document.getElementById('suite-scorecard');
  const ratioEl = document.getElementById('suite-score-ratio');
  const pctEl = document.getElementById('suite-score-pct');
  const badgeEl = document.getElementById('suite-verdict-badge');
  const avgPsnrEl = document.getElementById('suite-avg-psnr');
  const avgBerEl = document.getElementById('suite-avg-ber');
  const avgDmgEl = document.getElementById('suite-avg-damage');
  const catSummaryEl = document.getElementById('suite-category-summary');
  const thresholdsBox = document.getElementById('suite-thresholds-box');
  const explainBox = document.getElementById('suite-explanation-box');
  const modePill = document.getElementById('suite-mode-pill');

  const completed = results.length;
  const passed = results.filter((r) => r.ok).length;
  const pct = completed > 0 ? Math.round((passed / completed) * 100) : 0;

  if (scorecard) scorecard.classList.remove('hidden');
  if (ratioEl) ratioEl.textContent = `${passed} / ${completed}`;
  if (pctEl) pctEl.textContent = `(${pct}%)`;
  if (modePill) {
    const autoText = autoSwitchedFrom ? ` (Auto dari ${autoSwitchedFrom.toUpperCase()})` : '';
    modePill.textContent = `${mode.toUpperCase()}${autoText} • ${completed}/${totalPlanned} tes${aborted ? ' (Dihentikan)' : ''}`;
  }

  let verdictText = 'RAPUH (LOSSLESS ONLY)';
  let verdictCls = 'px-3 py-1 rounded-full text-xs font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
  if (pct >= 75) {
    verdictText = 'SANGAT TANGGUH';
    verdictCls = 'px-3 py-1 rounded-full text-xs font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40';
  } else if (pct >= 40) {
    verdictText = 'KETAHANAN SEDANG';
    verdictCls = 'px-3 py-1 rounded-full text-xs font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40';
  }
  if (badgeEl) {
    badgeEl.textContent = verdictText;
    badgeEl.className = verdictCls;
  }

  const finitePsnrs = results.map((r) => r.psnr).filter((v) => Number.isFinite(v));
  const avgPsnr = finitePsnrs.length
    ? `${(finitePsnrs.reduce((a, b) => a + b, 0) / finitePsnrs.length).toFixed(1)} dB`
    : '—';
  const avgBitDmg = completed
    ? `${(results.reduce((a, r) => a + Number(r.bitDamagePct || 0), 0) / completed).toFixed(2)}%`
    : '0.00%';
  const avgImgDmg = completed
    ? `${(results.reduce((a, r) => a + Number(r.imageDamagePct || 0), 0) / completed).toFixed(2)}%`
    : '0.00%';

  if (avgPsnrEl) avgPsnrEl.textContent = avgPsnr;
  if (avgBerEl) avgBerEl.textContent = avgBitDmg;
  if (avgDmgEl) avgDmgEl.textContent = avgImgDmg;

  const byCat = {};
  results.forEach((r) => {
    if (!byCat[r.category]) byCat[r.category] = { ok: 0, total: 0, corrected: 0 };
    byCat[r.category].total += 1;
    if (r.ok) {
      byCat[r.category].ok += 1;
      byCat[r.category].corrected += Number(r.corrected || 0);
    }
  });
  const catChips = Object.entries(byCat).map(([cat, s]) => `${cat} ${s.ok}/${s.total}`);
  if (catSummaryEl) catSummaryEl.textContent = catChips.join(' · ') || '—';

  if (thresholdsBox && completed > 0) {
    const byFamily = {};
    results.forEach((r) => {
      const fam = r.familyName || r.label;
      if (!byFamily[fam]) byFamily[fam] = [];
      byFamily[fam].push(r);
    });

    const thresholdItems = Object.entries(byFamily).map(([fam, items]) => {
      const okItems = items.filter((it) => it.ok);
      const failItems = items.filter((it) => !it.ok && !it.transportError);
      const lastOk = okItems.length ? okItems[okItems.length - 1] : null;
      const firstFail = failItems.length ? failItems[0] : null;

      let summaryHtml = '';
      if (lastOk && firstFail) {
        summaryHtml = `<span class="text-emerald-300">Bertahan s/d poin <strong>${escapeHtml(lastOk.pointLabel)}</strong> (rusak bit ${Number(lastOk.bitDamagePct).toFixed(2)}%)</span> &rarr; <span class="text-rose-300">Mulai rusak di poin <strong>${escapeHtml(firstFail.pointLabel)}</strong> (rusak bit ${Number(firstFail.bitDamagePct).toFixed(2)}%, visual ${Number(firstFail.imageDamagePct).toFixed(2)}%)</span>`;
      } else if (lastOk && !firstFail) {
        summaryHtml = `<span class="text-emerald-300">Lolos penuh hingga poin <strong>${escapeHtml(lastOk.pointLabel)}</strong> (rusak bit ${Number(lastOk.bitDamagePct).toFixed(2)}%, visual ${Number(lastOk.imageDamagePct).toFixed(2)}%)</span>`;
      } else if (firstFail) {
        summaryHtml = `<span class="text-rose-300">Sudah rusak sejak poin <strong>${escapeHtml(firstFail.pointLabel)}</strong> (rusak bit ${Number(firstFail.bitDamagePct).toFixed(2)}%, visual ${Number(firstFail.imageDamagePct).toFixed(2)}%)</span>`;
      } else {
        summaryHtml = `<span class="text-slate-400">Error jaringan / server</span>`;
      }

      return `<li class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 bg-slate-900/70 px-3 py-2 rounded-xl border border-slate-800/80"><span class="font-bold text-slate-200">${escapeHtml(fam)}</span><span class="text-[11px]">${summaryHtml}</span></li>`;
    }).join('');

    thresholdsBox.classList.remove('hidden');
    thresholdsBox.innerHTML = `
      <p class="font-bold text-amber-300 flex items-center space-x-1.5">
        <span>Poin Ketahanan &amp; Titik Patah Serangan</span>
      </p>
      <ul class="space-y-1.5">${thresholdItems}</ul>
    `;
  }

  if (explainBox && completed > 0) {
    const survivedCats = Object.entries(byCat).filter(([, s]) => s.ok === s.total).map(([c]) => c);
    const partialCats = Object.entries(byCat).filter(([, s]) => s.ok > 0 && s.ok < s.total).map(([c]) => c);
    const failedCats = Object.entries(byCat).filter(([, s]) => s.ok === 0).map(([c]) => c);
    const totalCorrected = results.reduce((sum, r) => sum + (r.ok ? Number(r.corrected || 0) : 0), 0);
    const fullCatRepairs = survivedCats.reduce((sum, c) => sum + Number(byCat[c]?.corrected || 0), 0);

    let domainNarrative = '';
    if (mode === 'robust') {
      domainNarrative =
        'Mode <strong class="text-emerald-300">Robust (Tahan Serangan)</strong> menanamkan bit pada frekuensi menengah kotak DCT 8×8, mengulang info pembuka 7×, dan menambah cadangan anti-rusak <strong class="text-violet-300">Reed-Solomon</strong>.';
    } else {
      domainNarrative =
        'Mode <strong class="text-cyan-300">LSB (Piksel Langsung)</strong> menyisipkan pesan pada bit paling kecil (bit 0) warna piksel. Kapasitasnya sangat besar, namun tidak punya fitur perbaikan otomatis sehingga perubahan warna sekecil ±1 langsung merusak bit pesan.';
    }

    const autoSwitchNote = autoSwitchedFrom
      ? `<p class="text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-2.5 py-1.5">Catatan: Pilihan radio sebelumnya adalah <strong>${escapeHtml(autoSwitchedFrom.toUpperCase())}</strong>, namun sistem otomatis mendeteksi Stego-PNG ini berformat <strong>${escapeHtml(mode.toUpperCase())}</strong> agar hasil uji akurat.</p>`
      : '';

    const survivalLine = survivedCats.length
      ? `<li><strong class="text-emerald-300">Kategori Lolos Penuh:</strong> ${escapeHtml(survivedCats.join(', '))}${fullCatRepairs > 0 ? ` (${fullCatRepairs} byte rusak diperbaiki otomatis oleh Reed-Solomon)` : ''}.</li>`
      : '';
    const partialLine = partialCats.length
      ? `<li><strong class="text-amber-300">Kategori Lolos Sebagian:</strong> ${escapeHtml(partialCats.join(', '))} — pesan bertahan pada serangan ringan, namun rusak saat kekuatannya melewati titik patah.</li>`
      : '';
    const eccTotalLine = mode === 'robust' && totalCorrected > 0
      ? `<li><strong class="text-violet-300">Perbaikan Otomatis (Reed-Solomon):</strong> Total ${totalCorrected} byte rusak berhasil dipulihkan otomatis pada serangan yang selamat.</li>`
      : '';
    let robustFailHint = 'Kekuatan serangan melebihi batas perbaikan otomatis Reed-Solomon.';
    if (mode === 'robust' && failedCats.includes('Geometris')) {
      robustFailHint = 'Serangan geometris (Putar/Potong/Ubah Ukuran) menggeser posisi piksel sehingga susunan kotak DCT 8×8 ikut bergeser.';
    } else if (mode === 'robust' && failedCats.includes('Pencahayaan')) {
      robustFailHint = 'Perubahan kontras menggeser nilai frekuensi melewati batas aman, atau geseran kecerahan menekan area putih/hitam mentok (255/0) sehingga nilainya terpotong (clipping).';
    }
    const failedLine = failedCats.length
      ? `<li><strong class="text-rose-300">Kategori Gagal:</strong> ${escapeHtml(failedCats.join(', '))}. ${
        mode === 'lsb'
          ? 'Perubahan nilai warna (termasuk mentok di batas 0/255 saat kecerahan digeser) langsung merusak bit LSB sehingga penanda pesan atau verifikasi kunci AES-256-GCM gagal. Gunakan Mode Robust jika gambar akan melalui kompresi atau edit ringan.'
          : robustFailHint
      }</li>`
      : '';

    explainBox.classList.remove('hidden');
    explainBox.innerHTML = `
      <p class="font-bold text-cyan-300 flex items-center space-x-1.5">
        <span>Analisis Otomatis Ketahanan Pesan (${escapeHtml(verdictText)})</span>
      </p>
      ${autoSwitchNote}
      <p>${domainNarrative}</p>
      <ul class="list-disc pl-5 space-y-1 text-[11px] text-slate-300">
        ${survivalLine}
        ${partialLine}
        ${eccTotalLine}
        ${failedLine}
      </ul>
    `;
  }
}

async function submitStressSuite() {
  if (state.suiteRunning) return;
  if (!state.attackFile) {
    const msg = 'Unggah Target Stego-Image terlebih dahulu sebelum menjalankan Auto Stress-Test.';
    setInlineAlert('attack-alert-box', 'warning', 'Target Stego-Image Kosong', msg);
    showToast(msg, 'warning', 'Target Kosong');
    return;
  }

  const modeEl = document.querySelector('input[name="attack-mode"]:checked');
  const selectedMode = modeEl && (modeEl.value === 'lsb' || modeEl.value === 'robust') ? modeEl.value : 'lsb';
  let effectiveMode = selectedMode;
  let autoSwitchedFrom = null;
  const key = document.getElementById('attack-key')?.value || '';
  const presetKey = getSuitePresetKey();
  const tests = STRESS_SUITE_PRESETS[presetKey] || STRESS_SUITE_PRESETS.quick;

  clearInlineAlert('attack-alert-box');
  state.suiteRunning = true;
  state.suiteResults = [];
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  state.suiteAbortController = controller;

  const placeholder = document.getElementById('suite-empty-placeholder');
  const progressWrap = document.getElementById('suite-progress-wrap');
  const progressLabel = document.getElementById('suite-progress-label');
  const progressPct = document.getElementById('suite-progress-pct');
  const progressBar = document.getElementById('suite-progress-bar');
  const scorecard = document.getElementById('suite-scorecard');
  const thresholdsBox = document.getElementById('suite-thresholds-box');
  const tableWrap = document.getElementById('suite-table-wrap');
  const tbody = document.getElementById('suite-results-body');
  const explainBox = document.getElementById('suite-explanation-box');
  const runBtn = document.getElementById('btn-run-suite');
  const stopBtn = document.getElementById('btn-stop-suite');

  if (placeholder) placeholder.classList.add('hidden');
  if (progressWrap) progressWrap.classList.remove('hidden');
  if (scorecard) scorecard.classList.add('hidden');
  if (thresholdsBox) {
    thresholdsBox.classList.add('hidden');
    thresholdsBox.innerHTML = '';
  }
  if (tableWrap) tableWrap.classList.remove('hidden');
  if (tbody) tbody.innerHTML = '';
  if (explainBox) {
    explainBox.classList.add('hidden');
    explainBox.innerHTML = '';
  }
  if (runBtn) runBtn.disabled = true;
  if (stopBtn) stopBtn.classList.remove('hidden');

  let aborted = false;
  let baselineInvalid = false;
  for (let i = 0; i < tests.length; i++) {
    if (!state.suiteRunning) {
      aborted = true;
      break;
    }
    const t = tests[i];
    const pctNow = Math.round((i / tests.length) * 100);
    if (progressLabel) progressLabel.textContent = `Menguji ${i + 1} / ${tests.length}: ${t.label}...`;
    if (progressPct) progressPct.textContent = `${pctNow}%`;
    if (progressBar) progressBar.style.width = `${pctNow}%`;

    const form = new FormData();
    form.append('image', state.attackFile);
    form.append('attack_type', t.type);
    form.append('intensity', t.intensity);
    form.append('mode', effectiveMode);
    form.append('key', key);

    let item;
    try {
      const fetchOpts = controller ? { method: 'POST', body: form, signal: controller.signal } : { method: 'POST', body: form };
      const res = await fetch('/api/attack', fetchOpts);
      const data = await res.json();
      if (!res.ok) {
        item = {
          category: t.category,
          familyName: t.familyName || t.label,
          pointLabel: t.pointLabel || String(t.intensity),
          intensity: t.intensity,
          label: t.label,
          ok: false,
          transportError: true,
          channelBer: 0,
          bitDamagePct: 0,
          imageDamagePct: 0,
          pixelChangedPct: null,
          bitErrors: 0,
          bitTotal: 0,
          psnr: NaN,
          ssim: '—',
          corrected: 0,
          eccText: 'Error',
          note: data.error || `HTTP ${res.status}`,
        };
      } else {
        if (i === 0 && data.pre_attack_valid === false) {
          baselineInvalid = true;
          const baseErr = data.pre_attack_error || data.error || 'Stego-PNG tidak dapat didekode sebelum serangan dijalankan.';
          setInlineAlert('attack-alert-box', 'error', 'Baseline Stego-PNG Tidak Siap Diuji', baseErr);
          showToast(baseErr, 'error', 'Uji Dihentikan');
          if (tableWrap) tableWrap.classList.add('hidden');
          if (placeholder) placeholder.classList.remove('hidden');
          if (progressWrap) progressWrap.classList.add('hidden');
          break;
        }
        if (data.mode_used && (data.mode_used === 'lsb' || data.mode_used === 'robust')) {
          if (data.auto_switched && !autoSwitchedFrom) {
            autoSwitchedFrom = selectedMode;
          }
          effectiveMode = data.mode_used;
        }
        const ok = data.decode_status === 'success' && Boolean(data.recovered_message);
        const stats = data.ecc_stats || {};
        const corrected = Number(stats.corrected || 0);
        const eccText = effectiveMode === 'robust'
          ? (data.ecc_success ? `${corrected} simbol diperbaiki` : 'Paritas terlampaui')
          : 'Tanpa ECC';
        const metrics = data.attack_metrics || {};
        const channelBer = Number(data.channel_ber || 0);
        const bitDamagePct = data.bit_damage_pct !== undefined
          ? Number(data.bit_damage_pct)
          : (data.channel_total_bits ? channelBer * 100 : Number(data.ber || 0) * 100);
        const imageDamagePct = data.image_damage_pct !== undefined
          ? Number(data.image_damage_pct)
          : (Number.isFinite(Number(metrics.ssim)) ? Math.max(0, (1 - Number(metrics.ssim)) * 100) : 0);
        item = {
          category: t.category,
          familyName: t.familyName || t.label,
          pointLabel: t.pointLabel || String(t.intensity),
          intensity: t.intensity,
          label: t.label,
          ok,
          transportError: false,
          channelBer,
          bitDamagePct,
          imageDamagePct,
          pixelChangedPct: data.pixel_changed_pct !== undefined ? Number(data.pixel_changed_pct) : null,
          bitErrors: Number(data.channel_bit_errors || 0),
          bitTotal: Number(data.channel_total_bits || 0),
          psnr: Number(metrics.psnr),
          ssim: metrics.ssim,
          corrected,
          eccText,
          note: ok ? `Pulih: "${data.recovered_message}"` : formatSuiteErrorNote(data.error),
        };
      }
    } catch (err) {
      if (err && err.name === 'AbortError') {
        aborted = true;
        break;
      }
      item = {
        category: t.category,
        familyName: t.familyName || t.label,
        pointLabel: t.pointLabel || String(t.intensity),
        intensity: t.intensity,
        label: t.label,
        ok: false,
        transportError: true,
        channelBer: 0,
        bitDamagePct: 0,
        imageDamagePct: 0,
        pixelChangedPct: null,
        bitErrors: 0,
        bitTotal: 0,
        psnr: NaN,
        ssim: '—',
        corrected: 0,
        eccText: 'Jaringan Error',
        note: err?.message || 'Gagal menghubungi server',
      };
    }

    state.suiteResults.push(item);
    renderStressSuiteRow(item);
    renderStressSuiteSummary(state.suiteResults, effectiveMode, tests.length, false, autoSwitchedFrom);
  }

  state.suiteRunning = false;
  state.suiteAbortController = null;
  if (runBtn) runBtn.disabled = false;
  if (stopBtn) stopBtn.classList.add('hidden');

  if (baselineInvalid) {
    return;
  }

  const finalDone = state.suiteResults.length;
  const finalPct = tests.length ? Math.round((finalDone / tests.length) * 100) : 100;
  if (progressLabel) {
    progressLabel.textContent = aborted
      ? `Dihentikan oleh pengguna (${finalDone} / ${tests.length} tes selesai)`
      : `Selesai! ${finalDone} / ${tests.length} skenario serangan diuji.`;
  }
  if (progressPct) progressPct.textContent = `${finalPct}%`;
  if (progressBar) progressBar.style.width = `${finalPct}%`;

  renderStressSuiteSummary(state.suiteResults, effectiveMode, tests.length, aborted, autoSwitchedFrom);
  if (!aborted && finalDone > 0) {
    const passed = state.suiteResults.filter((r) => r.ok).length;
    showToast(
      `Auto Stress-Test selesai: ${passed}/${finalDone} serangan berhasil dilewati pesan.`,
      passed > 0 ? 'success' : 'warning',
      'Rapor Ketahanan Siap'
    );
  }
}

// ---------------------------------------------------------------------------
//  DOM Event Wiring & Bootstrap
// ---------------------------------------------------------------------------
function bindEvents() {
  const brandBtn = document.getElementById('brand-logo-btn');
  if (brandBtn) brandBtn.addEventListener('click', () => switchTab('dashboard'));

  const themeBtn = document.getElementById('btn-theme-toggle');
  if (themeBtn) themeBtn.addEventListener('click', toggleTheme);

  ['dashboard', 'encode', 'decode', 'bitplanes', 'robustness'].forEach((tab) => {
    const btn = document.getElementById(`tab-btn-${tab}`);
    if (btn) btn.addEventListener('click', () => switchTab(tab));
  });

  const dashNavMap = [
    ['btn-dash-go-encode', () => switchTab('encode')],
    ['btn-dash-go-decode', () => switchTab('decode')],
    ['btn-dash-go-suite', () => {
      switchTab('robustness');
      switchLabMode('suite');
    }],
    ['btn-dash-card-encode', () => switchTab('encode')],
    ['btn-dash-card-decode', () => switchTab('decode')],
    ['btn-dash-card-bitplanes', () => switchTab('bitplanes')],
    ['btn-dash-card-robustness', () => switchTab('robustness')],
  ];
  dashNavMap.forEach(([id, handler]) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('click', handler);
  });

  setupDropzone('encode-dropzone', 'encode-image-input', handleEncodeFile);
  setupDropzone('decode-dropzone', 'decode-image-input', handleDecodeFile);
  setupDropzone('bitplanes-dropzone', 'bitplane-image-input', submitBitplanesFile);
  setupDropzone('attack-dropzone', 'attack-image-input', handleAttackFile);
  setupDropzone('bench-dropzone', 'bench-image-input', handleBenchFile);

  const clearEncodeBtn = document.getElementById('btn-clear-encode');
  if (clearEncodeBtn) clearEncodeBtn.addEventListener('click', clearEncodeImage);
  const clearDecodeBtn = document.getElementById('btn-clear-decode');
  if (clearDecodeBtn) clearDecodeBtn.addEventListener('click', clearDecodeImage);
  const clearAttackBtn = document.getElementById('btn-clear-attack');
  if (clearAttackBtn) clearAttackBtn.addEventListener('click', clearAttackImage);
  const clearBenchBtn = document.getElementById('btn-clear-bench');
  if (clearBenchBtn) clearBenchBtn.addEventListener('click', clearBenchFile);

  document.querySelectorAll('input[name="encode-mode"]').forEach((el) => {
    el.addEventListener('change', updateCapacity);
  });

  const encodeMsg = document.getElementById('encode-message');
  if (encodeMsg) encodeMsg.addEventListener('input', handleMessageInput);
  const clearMsgBtn = document.getElementById('btn-clear-message');
  if (clearMsgBtn && encodeMsg) {
    clearMsgBtn.addEventListener('click', () => {
      encodeMsg.value = '';
      handleMessageInput();
    });
  }

  const encodeKey = document.getElementById('encode-key');
  if (encodeKey) encodeKey.addEventListener('input', handleKeyInput);

  const keyToggles = [
    ['btn-toggle-encode-key', 'encode-key'],
    ['btn-toggle-decode-key', 'decode-key'],
    ['btn-toggle-attack-key', 'attack-key'],
    ['btn-toggle-bench-key', 'bench-key'],
  ];
  keyToggles.forEach(([btnId, inpId]) => {
    const btn = document.getElementById(btnId);
    if (btn) btn.addEventListener('click', () => togglePasswordVisibility(inpId));
  });

  const runEncodeBtn = document.getElementById('btn-run-encode');
  if (runEncodeBtn) runEncodeBtn.addEventListener('click', submitEncode);
  const toggleHeatmapBtn = document.getElementById('btn-toggle-heatmap');
  if (toggleHeatmapBtn) toggleHeatmapBtn.addEventListener('click', toggleHeatmapView);

  const sendDecodeBtn = document.getElementById('btn-send-to-decode');
  if (sendDecodeBtn) sendDecodeBtn.addEventListener('click', () => sendStegoToTab('decode'));
  const sendBitplanesBtn = document.getElementById('btn-send-to-bitplanes');
  if (sendBitplanesBtn) sendBitplanesBtn.addEventListener('click', () => sendStegoToTab('bitplanes'));
  const sendAttackBtn = document.getElementById('btn-send-to-attack');
  if (sendAttackBtn) sendAttackBtn.addEventListener('click', () => sendStegoToTab('robustness'));

  const animPrevBtn = document.getElementById('anim-prev');
  const animPlayBtn = document.getElementById('anim-play');
  const animNextBtn = document.getElementById('anim-next');
  if (animPrevBtn) animPrevBtn.addEventListener('click', animPrev);
  if (animPlayBtn) animPlayBtn.addEventListener('click', animTogglePlay);
  if (animNextBtn) animNextBtn.addEventListener('click', animNext);

  document.querySelectorAll('.stage-tab').forEach((tabEl) => {
    tabEl.addEventListener('click', () => {
      if (!state.animTrace) return;
      setAnimStage(Number(tabEl.getAttribute('data-stage') || '1'));
    });
  });

  const runDecodeBtn = document.getElementById('btn-run-decode');
  if (runDecodeBtn) runDecodeBtn.addEventListener('click', submitDecode);
  const copyDecodedBtn = document.getElementById('btn-copy-decoded');
  if (copyDecodedBtn) copyDecodedBtn.addEventListener('click', copyDecodedText);
  const saveDecodedBtn = document.getElementById('btn-save-decoded');
  if (saveDecodedBtn) saveDecodedBtn.addEventListener('click', saveDecodedText);

  const bpChannel = document.getElementById('bitplane-channel');
  if (bpChannel) {
    bpChannel.addEventListener('change', () => {
      if (state.bitplaneFile) submitBitplanesFile(state.bitplaneFile);
    });
  }
  const modalCloseBtn = document.getElementById('bitplane-modal-close');
  const modalBackdrop = document.getElementById('bitplane-modal-backdrop');
  if (modalCloseBtn) modalCloseBtn.addEventListener('click', closeBitplaneModal);
  if (modalBackdrop) modalBackdrop.addEventListener('click', closeBitplaneModal);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeBitplaneModal();
  });

  const labSingleBtn = document.getElementById('btn-lab-mode-single');
  const labSuiteBtn = document.getElementById('btn-lab-mode-suite');
  const labBenchBtn = document.getElementById('btn-lab-mode-benchmark');
  if (labSingleBtn) labSingleBtn.addEventListener('click', () => switchLabMode('single'));
  if (labSuiteBtn) labSuiteBtn.addEventListener('click', () => switchLabMode('suite'));
  if (labBenchBtn) labBenchBtn.addEventListener('click', () => switchLabMode('benchmark'));

  const benchMsg = document.getElementById('bench-message');
  const benchKey = document.getElementById('bench-key');
  if (benchMsg) benchMsg.addEventListener('input', validateBenchPayloadBudget);
  if (benchKey) benchKey.addEventListener('input', validateBenchPayloadBudget);

  const attackType = document.getElementById('attack-type');
  const attackSlider = document.getElementById('attack-intensity');
  if (attackType) attackType.addEventListener('change', updateAttackSliders);
  if (attackSlider) attackSlider.addEventListener('input', updateAttackIntensityDisplay);

  const runAttackBtn = document.getElementById('btn-run-attack');
  if (runAttackBtn) runAttackBtn.addEventListener('click', submitAttack);
  const runSuiteBtn = document.getElementById('btn-run-suite');
  if (runSuiteBtn) runSuiteBtn.addEventListener('click', submitStressSuite);
  const stopSuiteBtn = document.getElementById('btn-stop-suite');
  if (stopSuiteBtn) stopSuiteBtn.addEventListener('click', stopStressSuite);
  const runBenchBtn = document.getElementById('btn-run-benchmark');
  if (runBenchBtn) runBenchBtn.addEventListener('click', submitBenchmark);
}

function initApp() {
  bindEvents();
  initComparisonSlider();
  updateAttackSliders();
  handleMessageInput();
  loadThemePreference();
  refreshIcons();
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', initApp);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    state,
    escapeHtml,
    setInlineAlert,
    showOversizedResizeAlert,
    estimatePasswordEntropyBits,
    updateKeyStrengthUI,
    updateCapacityUI,
    renderEncodeResult,
    setAnimStage,
    renderAnimStage,
    renderBitplanes,
    renderAttackResult,
    renderBenchmarkResult,
    submitAttack,
    submitStressSuite,
    stopStressSuite,
    STRESS_SUITE_PRESETS,
    submitBitplanesFile,
    switchTab,
    switchLabMode,
    applyTheme,
    toggleTheme,
    loadThemePreference,
    initApp,
  };
}
