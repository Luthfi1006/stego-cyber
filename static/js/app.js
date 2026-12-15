/**
 * StegoLab v4.0 PRO — Frontend Application, Security & Animation Engine
 * 100% CSP-compliant (script-src 'self', zero inline handlers, XSS-hardened).
 */

const state = {
  activeTab: 'encode',
  labMode: 'single',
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
  cryptoOverheadBytes: 49,
  showingHeatmap: false,
  animStage: 1,
  animTrace: null,
  animTimer: null,
  animPlaying: false,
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
  { label: 'Bit 0 (LSB)', tag: 'Stego / Noise Plane', desc: 'Least Significant Bit (2^0). Contains pseudo-random noise and spatial LSB payload bits.' },
  { label: 'Bit 1', tag: 'Sub-Visual Detail', desc: 'Second least significant bit (2^1). Fine sensor noise and subtle dithering.' },
  { label: 'Bit 2', tag: 'Micro-Texture', desc: 'Bitplane 2 (2^2). High-frequency surface micro-textures.' },
  { label: 'Bit 3', tag: 'Fine Gradient', desc: 'Bitplane 3 (2^3). Mid-level tonal transitions and local gradients.' },
  { label: 'Bit 4', tag: 'Mid Shading', desc: 'Bitplane 4 (2^4). Recognizable regional shading and object boundaries.' },
  { label: 'Bit 5', tag: 'Core Shapes', desc: 'Bitplane 5 (2^5). Dominant geometric forms and luminance regions.' },
  { label: 'Bit 6', tag: 'Primary Edges', desc: 'Bitplane 6 (2^6). High-contrast structural edges and silhouettes.' },
  { label: 'Bit 7 (MSB)', tag: 'Structural Contour', desc: 'Most Significant Bit (2^7). Carries 50%+ of total signal energy and macro structure.' },
];

// ---------------------------------------------------------------------------
//  Security & Encoding Helpers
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

function refreshIcons() {
  if (typeof window !== 'undefined' && window.lucide && typeof window.lucide.createIcons === 'function') {
    window.lucide.createIcons();
  }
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
      defaultTitle: 'System Notice',
    },
    success: {
      border: 'border-emerald-500/50',
      bg: 'bg-slate-950/95',
      text: 'text-emerald-300',
      icon: 'check-circle-2',
      defaultTitle: 'Operation Successful',
    },
    warning: {
      border: 'border-amber-500/50',
      bg: 'bg-slate-950/95',
      text: 'text-amber-300',
      icon: 'alert-triangle',
      defaultTitle: 'Warning',
    },
    error: {
      border: 'border-rose-500/60',
      bg: 'bg-slate-950/95',
      text: 'text-rose-300',
      icon: 'shield-alert',
      defaultTitle: 'Security / Engine Alert',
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
    <button type="button" data-toast-close="1" class="text-slate-500 hover:text-slate-200 transition-colors shrink-0" aria-label="Dismiss notification">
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
  setTimeout(removeToast, 4500);
}

// ---------------------------------------------------------------------------
//  Tab Switching & Lab Mode Switching
// ---------------------------------------------------------------------------
function switchTab(tab) {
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
  state.labMode = mode === 'benchmark' ? 'benchmark' : 'single';
  const isBench = state.labMode === 'benchmark';

  const singleCtrl = document.getElementById('attack-single-controls');
  const benchCtrl = document.getElementById('attack-benchmark-panel');
  const singleRes = document.getElementById('attack-single-results');
  const benchRes = document.getElementById('attack-benchmark-results');
  const btnAttack = document.getElementById('btn-run-attack');
  const btnBench = document.getElementById('btn-run-benchmark');
  const tabSingle = document.getElementById('btn-lab-mode-single');
  const tabBench = document.getElementById('btn-lab-mode-benchmark');

  if (singleCtrl) singleCtrl.classList.toggle('hidden', isBench);
  if (benchCtrl) benchCtrl.classList.toggle('hidden', !isBench);
  if (singleRes) singleRes.classList.toggle('hidden', isBench);
  if (benchRes) benchRes.classList.toggle('hidden', !isBench);
  if (btnAttack) btnAttack.classList.toggle('hidden', isBench);
  if (btnBench) btnBench.classList.toggle('hidden', !isBench);

  if (tabSingle && tabBench) {
    if (isBench) {
      tabBench.className = 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 transition-all';
      tabSingle.className = 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold text-slate-400 hover:text-slate-200 transition-all';
    } else {
      tabSingle.className = 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 transition-all';
      tabBench.className = 'px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold text-slate-400 hover:text-slate-200 transition-all';
    }
  }

  // Convenience: pre-populate benchmark cover from encodeFile if not yet loaded
  if (isBench && !state.benchFile && state.encodeFile) {
    handleBenchFile(state.encodeFile);
    const encMsg = document.getElementById('encode-message');
    const benchMsg = document.getElementById('bench-message');
    if (encMsg && benchMsg && encMsg.value.trim()) {
      benchMsg.value = encMsg.value;
    }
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

  let tier = 'Weak';
  let colorText = 'text-rose-400 font-bold';
  let colorBar = 'bg-rose-500';
  if (bits >= 80) {
    tier = 'Military-Grade';
    colorText = 'text-emerald-400 font-bold';
    colorBar = 'bg-emerald-400';
  } else if (bits >= 56) {
    tier = 'Strong';
    colorText = 'text-cyan-400 font-bold';
    colorBar = 'bg-cyan-400';
  } else if (bits >= 36) {
    tier = 'Moderate';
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
  state.encodeFile = file;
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
    if (previewName) previewName.textContent = file.name;

    const img = new Image();
    img.onload = () => {
      if (state.encodeFile !== file) return;
      const dimsEl = document.getElementById('encode-preview-dims');
      const coverView = document.getElementById('img-cover-view');
      if (dimsEl) dimsEl.textContent = `${img.width} x ${img.height} px`;
      if (coverView) coverView.src = e.target.result;
    };
    img.src = e.target.result;
    updateCapacity();
  };
  reader.readAsDataURL(file);
}

function clearEncodeImage(e) {
  if (e && e.stopPropagation) e.stopPropagation();
  state.encodeFile = null;
  state.maxCapacity = 0;
  const promptEl = document.getElementById('encode-dropzone-prompt');
  const previewEl = document.getElementById('encode-dropzone-preview');
  const inputEl = document.getElementById('encode-image-input');
  if (promptEl) promptEl.classList.remove('hidden');
  if (previewEl) previewEl.classList.add('hidden');
  if (inputEl) inputEl.value = '';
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
      showToast(data.error || 'Unable to calculate image capacity.', 'error', 'Capacity Check Failed');
      return;
    }
    state.maxCapacity = data.capacity_bytes || 0;
    if (typeof data.crypto_overhead_bytes === 'number') {
      state.cryptoOverheadBytes = data.crypto_overhead_bytes;
    }
    updateCapacityUI();
  } catch (err) {
    if (state.encodeFile !== file || getEncodeMode() !== mode) return;
    showToast(`Failed to query capacity: ${err.message}`, 'error');
  }
}

function updateCapacityUI() {
  const msgEl = document.getElementById('encode-message');
  const keyEl = document.getElementById('encode-key');
  const labelEl = document.getElementById('capacity-label');
  const bar = document.getElementById('capacity-bar');
  const noteEl = document.getElementById('capacity-overhead-note');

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
      noteEl.textContent = `Capacity exceeded by ${totalBytes - cap} B! Shorten message or switch to PRNG-LSB.`;
    } else if (hasKey) {
      noteEl.className = 'text-[10px] font-mono text-cyan-300';
      noteEl.textContent = `Payload: ${rawBytes}B UTF-8 + ${overhead}B AES-256-GCM v2 envelope (pre-compression budget).`;
    } else {
      noteEl.className = 'text-[10px] font-mono text-slate-400';
      noteEl.textContent = 'Raw UTF-8 mode (0B crypto envelope). Add Stego-Key to enable AES-256-GCM.';
    }
  }
}

function handleMessageInput() {
  const msgEl = document.getElementById('encode-message');
  const countEl = document.getElementById('message-char-count');
  const msg = msgEl ? msgEl.value : '';
  const byteLen = new TextEncoder().encode(msg).length;
  if (countEl) countEl.textContent = `${msg.length} chars (${byteLen} B)`;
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
    if (previewName) previewName.textContent = file.name;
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
}

function handleAttackFile(file) {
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
    if (previewName) previewName.textContent = file.name;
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
}

function handleBenchFile(file) {
  state.benchFile = file;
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
    if (previewName) previewName.textContent = file.name;
  };
  reader.readAsDataURL(file);
}

function clearBenchFile(e) {
  if (e && e.stopPropagation) e.stopPropagation();
  state.benchFile = null;
  const promptEl = document.getElementById('bench-dropzone-prompt');
  const previewEl = document.getElementById('bench-dropzone-preview');
  const inputEl = document.getElementById('bench-image-input');
  if (promptEl) promptEl.classList.remove('hidden');
  if (previewEl) previewEl.classList.add('hidden');
  if (inputEl) inputEl.value = '';
}

// ---------------------------------------------------------------------------
//  Attack Slider Configuration
// ---------------------------------------------------------------------------
const ATTACK_CONFIGS = {
  brightness: { min: -50, max: 50, step: 1, val: 10, label: 'Brightness Delta:', toEngine: (v) => v },
  gaussian_noise: { min: 0, max: 30, step: 1, val: 5, label: 'Noise Sigma:', toEngine: (v) => v },
  noise: { min: 0, max: 20, step: 1, val: 2, label: 'Impulse Noise:', toEngine: (v) => v / 100 },
  speckle: { min: 0, max: 20, step: 1, val: 4, label: 'Speckle Variance:', toEngine: (v) => v / 100 },
  gaussian_blur: { min: 0, max: 5, step: 0.1, val: 0.6, label: 'Blur Sigma:', toEngine: (v) => v },
  blur: { min: 0, max: 5, step: 0.1, val: 0.6, label: 'Blur Sigma:', toEngine: (v) => v },
  median_blur: { min: 3, max: 15, step: 2, val: 3, label: 'Median Kernel:', toEngine: (v) => v },
  sharpen: { min: 0, max: 3, step: 0.1, val: 1, label: 'Sharpen Amount:', toEngine: (v) => v },
  jpeg: { min: 10, max: 95, step: 1, val: 75, label: 'JPEG Quality:', toEngine: (v) => v },
  rotate: { min: -45, max: 45, step: 1, val: 5, label: 'Rotation Angle:', toEngine: (v) => v },
  crop: { min: 1, max: 40, step: 1, val: 10, label: 'Crop Edge:', toEngine: (v) => v / 100 },
  contrast: { min: 50, max: 200, step: 1, val: 120, label: 'Contrast Factor:', toEngine: (v) => v / 100 },
  histogram_eq: { min: 0, max: 1, step: 1, val: 0, label: 'No Parameter:', toEngine: (v) => v },
  resize: { min: 10, max: 100, step: 1, val: 80, label: 'Scale:', toEngine: (v) => v / 100 },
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
    showToast('Please select a cover image first.', 'warning', 'Missing Cover Image');
    return;
  }
  const messageEl = document.getElementById('encode-message');
  const message = messageEl ? messageEl.value : '';
  if (!message) {
    showToast('Please enter a secret message.', 'warning', 'Missing Payload');
    return;
  }

  const btn = document.getElementById('btn-run-encode');
  const originalHtml = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="animate-pulse">Processing...</span>';
  }

  const form = new FormData();
  form.append('image', state.encodeFile);
  form.append('message', message);
  form.append('key', document.getElementById('encode-key')?.value || '');
  form.append('mode', getEncodeMode());

  try {
    const res = await fetch('/api/encode', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok || data.error) {
      showToast(data.error || `Request failed (${res.status}).`, 'error', 'Encode Failed');
      return;
    }
    renderEncodeResult(data);
    showToast('Message embedded. Stego PNG and security metadata are ready.', 'success', 'Encode Complete');
  } catch (err) {
    showToast(`Network error: ${err.message}`, 'error', 'Connection Failed');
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

  state.lastStegoFile = base64ToFile(data.stego_image_base64, 'stego_image.png', 'image/png');
  state.lastStegoMode = data.mode_used || getEncodeMode();
  state.lastStegoKey = document.getElementById('encode-key')?.value || '';
  state.lastEncodeMessage = document.getElementById('encode-message')?.value || '';
  state.lastModifiedPixels = data.modified_pixels_count || 0;
  state.lastModifiedPct = data.modified_ratio_pct || 0;

  const heatmapBtn = document.getElementById('btn-toggle-heatmap');
  const heatmapStats = document.getElementById('heatmap-stats-badge');
  if (heatmapBtn) heatmapBtn.classList.remove('hidden');
  if (heatmapStats) heatmapStats.textContent = `${state.lastModifiedPixels.toLocaleString()} px changed (${state.lastModifiedPct}%)`;

  const pipeline = document.getElementById('encode-pipeline-bar');
  if (pipeline) pipeline.classList.remove('hidden');

  const badges = document.getElementById('encode-meta-badges');
  if (badges) {
    badges.classList.remove('hidden');
    const keyUsed = Boolean(data.crypto_applied);
    const compressed = Boolean(data.compressed);
    const modeLabel = data.mode_used === 'robust' ? 'ROBUST DCT+RS' : 'PRNG-LSB';
    badges.innerHTML = `
      <span class="px-2.5 py-1 rounded-lg bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">DOMAIN: ${escapeHtml(modeLabel)}</span>
      <span class="px-2.5 py-1 rounded-lg ${keyUsed ? 'bg-emerald-500/10 text-emerald-300 border border-emerald-500/30' : 'bg-slate-900 text-slate-400 border border-slate-700'}">AES-GCM: ${keyUsed ? 'ON' : 'OFF'}</span>
      <span class="px-2.5 py-1 rounded-lg ${compressed ? 'bg-amber-500/10 text-amber-300 border border-amber-500/30' : 'bg-slate-900 text-slate-400 border border-slate-700'}">DEFLATE: ${compressed ? 'ON' : 'OFF'}</span>
      <span class="px-2.5 py-1 rounded-lg bg-violet-500/10 text-violet-300 border border-violet-500/30">PBKDF2: 600k iterations</span>
    `;
  }

  state.animTrace = data.animation_trace || null;
  state.animStage = 1;
  animStop();
  renderAnimStage();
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
    if (label) label.textContent = state.showingHeatmap ? 'Back to Slider' : '25x Residual Map';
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
  const trace = state.animTrace;
  if (!c) return;
  if (!trace) {
    c.textContent = 'Run an encoding job to view the bit-level insertion animation.';
    c.className = 'bg-slate-950/90 rounded-xl p-4 border border-slate-800/80 min-h-[150px] flex flex-col justify-center font-mono text-xs text-slate-500 text-center italic';
    return;
  }

  const stage = state.animStage;
  if (stage === 1) {
    const bits = trace.sample_bits || [];
    const bitString = bits.map((bit) =>
      `<span class="inline-block ${Number(bit) === 1 ? 'text-cyan-300' : 'text-slate-500'}">${Number(bit) & 1}</span>`
    ).join('');
    const sampleText = escapeHtml(trace.sample_text || '');
    const cipherText = escapeHtml(trace.ciphertext_hex || '');
    const textLabel = trace.encrypted
      ? `<div class="flex items-center justify-between text-[10px] text-slate-400"><span>Encrypted Envelope Prefix (hex):</span><span class="font-mono text-amber-300">${cipherText.slice(0, 32)}${cipherText.length > 32 ? '…' : ''}</span></div>`
      : `<span class="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-100">“${sampleText}”</span>`;
    const compressedBadge = trace.compressed
      ? '<span class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">DEFLATE</span>'
      : '';
    c.innerHTML = `
      <div class="space-y-3 animate-fade">
        <p class="text-slate-300 text-[11px]">Stage 1 — ${trace.encrypted ? 'AES-256-GCM Encrypted Envelope' : 'Plaintext'} converted to bitstream:</p>
        <div class="flex items-center space-x-2 flex-wrap text-xs gap-y-1">
          ${textLabel}
          ${trace.encrypted ? '<span class="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300">AES-256-GCM</span>' : ''}
          ${compressedBadge}
          <span class="text-slate-500">→</span>
          <span class="text-cyan-400">UTF-8 / Bytes</span>
        </div>
        <div class="font-mono text-sm tracking-[0.15em] break-all p-2 bg-slate-900 rounded border border-slate-800 max-h-24 overflow-auto">${bitString}</div>
      </div>`;
  } else if (stage === 2) {
    if (trace.mode === 'robust') {
      const dct = trace.dct_preview || {};
      const coeffs = dct.coeffs || [];
      const rows = coeffs.map((coeff) => `
        <div class="grid grid-cols-5 gap-2 items-center text-[10px] py-1 border-b border-slate-800/60">
          <span class="text-slate-400">Blk ${escapeHtml(coeff.block || '')}</span>
          <span class="text-slate-400">Coeff ${escapeHtml(coeff.coord || '')}</span>
          <span class="text-slate-500">${escapeHtml(coeff.before)}</span>
          <span class="text-cyan-300">${escapeHtml(coeff.after)}</span>
          <span class="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-center">QIM bit ${escapeHtml(coeff.bit)}</span>
        </div>`).join('');
      c.innerHTML = `
        <div class="space-y-2">
          <p class="text-slate-300 text-[11px]">Stage 2 — DCT 8×8 block mid-frequency coefficient preview:</p>
          <div class="grid grid-cols-5 gap-2 text-[9px] font-bold text-slate-500 px-1"><span>Block</span><span>Coord</span><span>Before</span><span>After</span><span>Payload Bit</span></div>
          <div class="bg-slate-900 rounded border border-slate-800 p-2">${rows}</div>
          <p class="text-[10px] text-slate-400">QIM Δ=${escapeHtml(dct.delta ?? 50)} · RS(${escapeHtml(dct.rs_nsym ?? 50)}) · Header repeated ${escapeHtml(dct.header_rep ?? 7)}×</p>
        </div>`;
    } else {
      const pixels = (trace.original_pixels || []).slice(0, 8);
      const rows = pixels.map((pixel) => `
        <div class="flex items-center justify-between text-[11px] py-0.5 border-b border-slate-800/60">
          <span class="text-slate-400">Px ${escapeHtml(pixel.pixel)} · ${escapeHtml(pixel.channel)}</span>
          <span class="text-slate-200">${escapeHtml(pixel.value)}</span>
          <span class="text-slate-500 font-mono">${escapeHtml(pixel.binary)}</span>
        </div>`).join('');
      c.innerHTML = `
        <div class="space-y-2">
          <p class="text-slate-300 text-[11px]">Stage 2 — Inspecting PRNG-scattered carrier samples (8-bit RGB):</p>
          <div class="bg-slate-900 rounded border border-slate-800 p-2">${rows}</div>
        </div>`;
    }
  } else if (stage === 3) {
    if (trace.mode === 'robust') {
      const dct = trace.dct_preview || {};
      const coeffs = dct.coeffs || [];
      const rows = coeffs.map((coeff) => `
        <div class="flex items-center justify-between gap-2 text-[10px] py-1 border-b border-slate-800/60">
          <span class="text-slate-400">Block ${escapeHtml(coeff.block || '')} · DCT ${escapeHtml(coeff.coord || '')}</span>
          <span class="font-mono text-slate-500">${escapeHtml(coeff.before)} → <span class="text-cyan-300">${escapeHtml(coeff.after)}</span></span>
          <span class="px-1.5 py-0.5 rounded ${Number(coeff.bit) === 1 ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-700 text-slate-400'}">${Number(coeff.bit) === 1 ? 'QIM INDEX 1' : 'QIM INDEX 0'}</span>
        </div>`).join('');
      c.innerHTML = `
        <div class="space-y-2">
          <p class="text-slate-300 text-[11px]">Stage 3 — Dual-quantizer modulation + forward-error-correction pipeline:</p>
          <div class="flex flex-wrap gap-2 text-[10px] font-mono">
            <span class="px-2 py-1 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">DCT 8×8 mid-frequency</span>
            <span class="px-2 py-1 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">QIM Δ=${escapeHtml(dct.delta ?? 50)}</span>
            <span class="px-2 py-1 rounded bg-violet-500/10 text-violet-300 border border-violet-500/30">Reed-Solomon NSYM=${escapeHtml(dct.rs_nsym ?? 50)}</span>
          </div>
          <div class="bg-slate-900 rounded border border-slate-800 p-2">${rows}</div>
        </div>`;
    } else {
      const pixels = (trace.modified_pixels || []).slice(0, 8);
      const rows = pixels.map((pixel) => `
        <div class="flex items-center justify-between text-[11px] py-0.5 border-b border-slate-800/60 gap-2">
          <span class="text-slate-400">Px ${escapeHtml(pixel.pixel)} · ${escapeHtml(pixel.channel)}</span>
          <span class="text-slate-500 font-mono">${escapeHtml(pixel.orig_binary || '')} → <span class="text-cyan-300">${escapeHtml(pixel.binary || '')}</span></span>
          <span class="px-1.5 py-0.5 rounded ${pixel.changed ? 'bg-amber-500/15 text-amber-300' : 'bg-slate-700 text-slate-400'}">${pixel.changed ? 'FLIPPED ±1' : 'MATCHED'}</span>
          <span class="px-1.5 py-0.5 rounded ${Number(pixel.embedded_bit) === 1 ? 'bg-cyan-500/20 text-cyan-300' : 'bg-slate-700 text-slate-400'}">bit ${escapeHtml(pixel.embedded_bit)}</span>
        </div>`).join('');
      c.innerHTML = `
        <div class="space-y-2">
          <p class="text-slate-300 text-[11px]">Stage 3 — Payload bits are assigned to the LSB of scattered RGB channels:</p>
          <div class="bg-slate-900 rounded border border-slate-800 p-2">${rows}</div>
        </div>`;
    }
  } else if (stage === 4) {
    const stegoImg = document.getElementById('img-stego-view');
    const src = stegoImg && stegoImg.src ? escapeHtml(stegoImg.src) : '';
    c.innerHTML = `
      <div class="space-y-3 text-center">
        <p class="text-slate-300 text-[11px]">Stage 4 — Stego-image assembled with ${trace.mode === 'robust' ? 'DCT+QIM+Reed-Solomon redundancy' : 'scattered LSB insertion'}.</p>
        <div class="flex items-center justify-center space-x-3">
          ${src ? `<img src="${src}" class="h-20 rounded border border-cyan-500/40 shadow-lg shadow-cyan-500/10" alt="stego">` : ''}
          <span class="text-emerald-400 text-2xl">✓</span>
        </div>
        <p class="text-emerald-400 text-[11px] font-mono">Stego canvas ready — export as lossless PNG.</p>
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
  const textEl = document.getElementById('anim-play-text');
  if (textEl) textEl.textContent = 'Pause';
  state.animTimer = setInterval(() => {
    if (state.animStage >= 4) {
      animStop();
      return;
    }
    setAnimStage(state.animStage + 1);
  }, 1400);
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
    showToast('Encode an image first before forwarding to another module.', 'warning');
    return;
  }

  if (targetTab === 'decode') {
    handleDecodeFile(state.lastStegoFile);
    const radio = document.querySelector(`input[name="decode-mode"][value="${state.lastStegoMode}"]`);
    if (radio) radio.checked = true;
    const decodeKeyEl = document.getElementById('decode-key');
    if (decodeKeyEl) decodeKeyEl.value = state.lastStegoKey;
    switchTab('decode');
    showToast('Stego-PNG loaded into Decode tab with matching mode & key.', 'info', 'Pipeline Ready');
  } else if (targetTab === 'bitplanes') {
    state.bitplaneFile = state.lastStegoFile;
    const fileLabel = document.getElementById('bitplane-file-name');
    if (fileLabel) fileLabel.textContent = state.lastStegoFile.name;
    switchTab('bitplanes');
    submitBitplanesFile(state.lastStegoFile);
    showToast('Stego-PNG transferred to Bitplane Forensic Lab.', 'info', 'Pipeline Ready');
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
    showToast('Stego-PNG armed in Robustness Attack Simulator.', 'info', 'Pipeline Ready');
  }
}

// ---------------------------------------------------------------------------
//  DECODE Submit & Clipboard/Download Helpers
// ---------------------------------------------------------------------------
async function submitDecode() {
  if (!state.decodeFile) {
    showToast('Please select a stego-image first.', 'warning', 'Missing Stego Image');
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

  if (out) out.textContent = 'Extracting...';
  if (btn) btn.disabled = true;

  try {
    const res = await fetch('/api/decode', { method: 'POST', body: form });
    const data = await res.json();
    if (box) box.classList.remove('hidden');

    if (!res.ok || data.status === 'fail' || (data.error && !data.extracted_message)) {
      state.lastDecodedText = '';
      if (out) {
        out.textContent = data.error || 'Extraction failed.';
        out.classList.remove('text-cyan-300');
        out.classList.add('text-rose-400');
      }
      if (modeBadge) {
        modeBadge.textContent = (data.mode_used || mode).toUpperCase();
        modeBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700';
      }
      if (authBadge) {
        authBadge.textContent = data.encrypted ? 'KEY / TAG ERROR' : 'UNVERIFIED';
        authBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
      }
      if (eccBadge) {
        eccBadge.textContent = 'FAILED';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-400 border border-rose-500/30';
      }
      showToast(data.error || 'Extraction failed.', 'error', 'Decode Failed');
      return;
    }

    const msg = data.extracted_message || '';
    state.lastDecodedText = msg;
    if (out) {
      out.classList.remove('text-rose-400');
      out.classList.add('text-cyan-300');
      out.textContent = msg || '(empty message)';
    }

    const usedMode = data.mode_used || mode;
    if (modeBadge) {
      modeBadge.textContent = `${usedMode.toUpperCase()}${data.auto_switched ? ' (AUTO)' : ''}`;
      modeBadge.className = data.auto_switched
        ? 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40'
        : 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/35';
    }
    if (authBadge) {
      authBadge.textContent = data.encrypted ? 'AES-256-GCM VERIFIED' : 'UNENCRYPTED';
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
        eccBadge.textContent = corr > 0 ? `ECC OK (${corr} FIXED)` : 'ECC OK';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
      } else {
        eccBadge.textContent = 'ECC RESIDUAL ERRORS';
        eccBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-400 border border-amber-500/30';
      }
    }
    showToast('Hidden payload verified and extracted cleanly.', 'success', 'Decode Complete');
  } catch (err) {
    if (box) box.classList.remove('hidden');
    if (out) out.textContent = `Network error: ${err.message}`;
    showToast(`Network error: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function copyDecodedText() {
  if (!state.lastDecodedText) {
    showToast('No decoded text available to copy.', 'warning');
    return;
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(state.lastDecodedText);
      showToast('Decoded plaintext copied to clipboard.', 'success', 'Copied');
      return;
    }
  } catch (_err) {
    // Fallback below
  }
  showToast('Clipboard API unavailable; select text inside the box to copy.', 'info');
}

function saveDecodedText() {
  if (!state.lastDecodedText) {
    showToast('No decoded text available to save.', 'warning');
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
  if (titleEl) titleEl.textContent = `${meta.label} — Channel ${chLabel}`;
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
  state.bitplaneFile = file;
  const nameEl = document.getElementById('bitplane-file-name');
  if (nameEl) nameEl.textContent = file.name;

  const grid = document.getElementById('bitplanes-grid');
  const channelSelect = document.getElementById('bitplane-channel');
  const channel = channelSelect ? channelSelect.value : 'luma';
  state.bitplaneChannel = channel;

  if (grid) {
    grid.querySelectorAll('.bitplane-placeholder').forEach((p) => {
      const inner = p.querySelector('div:last-child');
      if (inner) inner.textContent = 'Slicing...';
    });
  }

  const form = new FormData();
  form.append('image', file);
  form.append('channel', channel);

  try {
    const res = await fetch('/api/bitplanes', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok || data.error) {
      showToast(data.error || 'Bitplane slicing failed.', 'error', 'Bitplane Error');
      return;
    }
    state.bitplanePlanes = data.bitplanes || [];
    renderBitplanes(state.bitplanePlanes, data.channel || channel);
  } catch (err) {
    showToast(`Network error: ${err.message}`, 'error');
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
        <p class="text-[10px] font-mono text-slate-500 mt-1.5 truncate">${escapeHtml(meta.tag)} · Click to zoom</p>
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
    showToast('Please select a stego-image to attack.', 'warning', 'Missing Target');
    return;
  }
  const type = document.getElementById('attack-type').value;
  const modeEl = document.querySelector('input[name="attack-mode"]:checked');
  const mode = modeEl ? modeEl.value : 'lsb';
  const rawIntensity = parseFloat(document.getElementById('attack-intensity').value);
  if (!Number.isFinite(rawIntensity)) {
    showToast('Attack intensity must be a valid number.', 'error', 'Invalid Intensity');
    return;
  }
  const intensity = getAttackConfig(type).toEngine(rawIntensity);

  const form = new FormData();
  form.append('image', state.attackFile);
  form.append('attack_type', type);
  form.append('intensity', intensity);
  form.append('mode', mode);
  form.append('key', document.getElementById('attack-key')?.value || '');

  const statusEl = document.getElementById('attack-recovery-status');
  const btn = document.getElementById('btn-run-attack');
  if (statusEl) {
    statusEl.textContent = 'Attacking...';
    statusEl.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700';
  }
  if (btn) btn.disabled = true;

  try {
    const res = await fetch('/api/attack', { method: 'POST', body: form });
    const data = await res.json();
    // A recovery failure is a *valid* experiment result (HTTP 200 + decode_status
    // "fail"), so it must still render the attacked image and metrics. Only a
    // genuine transport/validation failure (non-2xx) is treated as an error here.
    if (!res.ok) {
      showToast(data.error || 'Attack simulation failed.', 'error', 'Attack Error');
      if (statusEl) statusEl.textContent = 'Error';
      return;
    }
    renderAttackResult(data, mode);
  } catch (err) {
    showToast(`Network error: ${err.message}`, 'error');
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
  if (eccEl) {
    const stats = data.ecc_stats || {};
    eccEl.textContent = data.mode_used === 'robust'
      ? (data.ecc_success
        ? `Reed-Solomon: ${stats.corrected || 0} symbol errors corrected`
        : 'Reed-Solomon parity overwhelmed')
      : 'Spatial LSB (no ECC parity)';
  }

  const out = document.getElementById('attack-message-output');
  const status = document.getElementById('attack-recovery-status');
  const ok = data.decode_status === 'success' && Boolean(data.recovered_message);

  if (ok) {
    if (out) {
      out.classList.remove('text-rose-400');
      out.classList.add('text-slate-200');
      out.textContent = data.recovered_message;
    }
    if (status) {
      const usedMode = data.mode_used || mode;
      status.textContent = usedMode === 'robust' ? 'ROBUST RECOVERY OK' : 'RECOVERED';
      status.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
    }
  } else {
    if (out) {
      out.classList.remove('text-slate-200');
      out.classList.add('text-rose-400');
      out.textContent = `⚠ ${data.error || 'Message could not be recovered after this attack (payload destroyed).'}`;
    }
    if (status) {
      status.textContent = 'RECOVERY FAILED';
      status.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-400 border border-rose-500/30';
    }
  }
}

async function submitBenchmark() {
  if (!state.benchFile) {
    showToast('Select a cover image for Head-to-Head Arena first.', 'warning', 'Missing Cover Image');
    return;
  }
  const message = document.getElementById('bench-message')?.value || '';
  if (!message) {
    showToast('Enter a synchronized test payload for the Arena.', 'warning', 'Missing Payload');
    return;
  }

  const type = document.getElementById('attack-type').value;
  const rawIntensity = parseFloat(document.getElementById('attack-intensity').value);
  if (!Number.isFinite(rawIntensity)) {
    showToast('Attack intensity must be a valid number.', 'error', 'Invalid Intensity');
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
    btn.innerHTML = '<span class="animate-pulse">Benchmarking Both Domains...</span>';
  }

  try {
    const res = await fetch('/api/attack/benchmark', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok || data.error) {
      showToast(data.error || 'Arena benchmark failed.', 'error', 'Benchmark Error');
      return;
    }
    renderBenchmarkResult(data);
    showToast('Head-to-Head Arena benchmark complete.', 'success', 'Arena Complete');
  } catch (err) {
    showToast(`Network error: ${err.message}`, 'error');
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
    lsbStatusEl.textContent = lsbOk ? 'SURVIVED' : 'DESTROYED';
    lsbStatusEl.className = lsbOk
      ? 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
      : 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
  }
  if (robStatusEl) {
    robStatusEl.textContent = robOk ? 'SURVIVED' : 'DESTROYED';
    robStatusEl.className = robOk
      ? 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
      : 'px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
  }

  const lsbOut = document.getElementById('bench-lsb-output');
  const robOut = document.getElementById('bench-robust-output');
  if (lsbOut) {
    lsbOut.textContent = lsbOk ? lsb.recovered_message : `✖ ${lsb.error || 'Payload corrupted'}`;
    lsbOut.className = `p-2.5 bg-slate-900 rounded-xl border border-slate-800 text-[11px] font-mono break-all min-h-[44px] ${lsbOk ? 'text-emerald-300' : 'text-rose-400'}`;
  }
  if (robOut) {
    robOut.textContent = robOk ? rob.recovered_message : `✖ ${rob.error || 'Payload corrupted'}`;
    robOut.className = `p-2.5 bg-slate-900 rounded-xl border border-slate-800 text-[11px] font-mono break-all min-h-[44px] ${robOk ? 'text-emerald-300' : 'text-rose-400'}`;
  }

  const robEcc = rob.ecc_stats || {};
  setText(
    'bench-robust-ecc',
    rob.ecc_success
      ? `RS-ECC: Corrected ${robEcc.corrected || 0} symbol errors (Residual: 0)`
      : 'RS-ECC: Error correction threshold exceeded'
  );

  if (verdict) {
    verdict.classList.remove('hidden');
    if (robOk && !lsbOk) {
      verdict.className = 'p-3.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 text-xs font-mono';
      verdict.textContent = `WINNER: Robust DCT+QIM+RS! Spatial LSB broke (${((lsb.channel_ber || 0) * 100).toFixed(1)}% raw BER), while DCT+RS recovered 100% cleanly.`;
    } else if (robOk && lsbOk) {
      verdict.className = 'p-3.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-xs font-mono';
      verdict.textContent = 'BOTH SURVIVED: Distortion was mild enough for both spatial LSB and frequency-domain DCT+RS.';
    } else if (!robOk && lsbOk) {
      verdict.className = 'p-3.5 rounded-xl border border-amber-500/40 bg-amber-500/10 text-amber-300 text-xs font-mono';
      verdict.textContent = 'Spatial LSB survived this specific transform while DCT grid drifted.';
    } else {
      verdict.className = 'p-3.5 rounded-xl border border-rose-500/40 bg-rose-500/10 text-rose-300 text-xs font-mono';
      verdict.textContent = 'EXTREME DISTORTION: Both spatial LSB and DCT+QIM+RS exceeded their recovery thresholds.';
    }
  }
}

// ---------------------------------------------------------------------------
//  DOM Event Wiring & Bootstrap
// ---------------------------------------------------------------------------
function bindEvents() {
  const brandBtn = document.getElementById('brand-logo-btn');
  if (brandBtn) brandBtn.addEventListener('click', () => switchTab('encode'));

  ['encode', 'decode', 'bitplanes', 'robustness'].forEach((tab) => {
    const btn = document.getElementById(`tab-btn-${tab}`);
    if (btn) btn.addEventListener('click', () => switchTab(tab));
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
  const labBenchBtn = document.getElementById('btn-lab-mode-benchmark');
  if (labSingleBtn) labSingleBtn.addEventListener('click', () => switchLabMode('single'));
  if (labBenchBtn) labBenchBtn.addEventListener('click', () => switchLabMode('benchmark'));

  const attackType = document.getElementById('attack-type');
  const attackSlider = document.getElementById('attack-intensity');
  if (attackType) attackType.addEventListener('change', updateAttackSliders);
  if (attackSlider) attackSlider.addEventListener('input', updateAttackIntensityDisplay);

  const runAttackBtn = document.getElementById('btn-run-attack');
  if (runAttackBtn) runAttackBtn.addEventListener('click', submitAttack);
  const runBenchBtn = document.getElementById('btn-run-benchmark');
  if (runBenchBtn) runBenchBtn.addEventListener('click', submitBenchmark);
}

function initApp() {
  bindEvents();
  initComparisonSlider();
  updateAttackSliders();
  handleMessageInput();
  refreshIcons();
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', initApp);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    state,
    escapeHtml,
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
    switchTab,
    switchLabMode,
    initApp,
  };
}