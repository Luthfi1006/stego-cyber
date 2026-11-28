/**
 * StegoLab - Frontend Logic & Animation Engine
 */

// State
const state = {
  activeTab: 'encode',
  encodeFile: null,
  decodeFile: null,
  attackFile: null,
  maxCapacity: 0,
  animStage: 1,
  animTrace: null,
  animTimer: null,
  animPlaying: false,
};

// ---------------------------------------------------------------------------
//  Tab Switching
// ---------------------------------------------------------------------------
function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.remove('active', 'bg-cyan-500/10', 'text-cyan-400', 'border', 'border-cyan-500/30');
    btn.classList.add('text-slate-400');
  });

  const sec = document.getElementById(`section-${tab}`);
  const btn = document.getElementById(`tab-btn-${tab}`);
  if (sec) sec.classList.remove('hidden');
  if (btn) {
    btn.classList.add('active', 'bg-cyan-500/10', 'text-cyan-400', 'border', 'border-cyan-500/30');
    btn.classList.remove('text-slate-400');
  }
}

// ---------------------------------------------------------------------------
//  Password Visibility Toggle
// ---------------------------------------------------------------------------
function togglePasswordVisibility(inputId, btn) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  inp.type = inp.type === 'password' ? 'text' : 'password';
}

// ---------------------------------------------------------------------------
//  Drag & Drop Setup Helper
// ---------------------------------------------------------------------------
function setupDropzone(dropzoneId, inputId, onFileSelected) {
  const zone = document.getElementById(dropzoneId);
  const input = document.getElementById(inputId);
  if (!zone || !input) return;

  zone.addEventListener('click', () => input.click());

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
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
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
    document.getElementById('encode-dropzone-prompt').classList.add('hidden');
    const pvw = document.getElementById('encode-dropzone-preview');
    pvw.classList.remove('hidden');
    document.getElementById('encode-preview-img').src = e.target.result;
    document.getElementById('encode-preview-name').textContent = file.name;

    // read dimensions
    const img = new Image();
    img.onload = () => {
      document.getElementById('encode-preview-dims').textContent = `${img.width} x ${img.height} px`;
      // also set cover image in comparison slider
      document.getElementById('img-cover-view').src = e.target.result;
    };
    img.src = e.target.result;
    updateCapacity();
  };
  reader.readAsDataURL(file);
}

function clearEncodeImage(e) {
  e && e.stopPropagation();
  state.encodeFile = null;
  state.maxCapacity = 0;
  document.getElementById('encode-dropzone-prompt').classList.remove('hidden');
  document.getElementById('encode-dropzone-preview').classList.add('hidden');
  document.getElementById('encode-image-input').value = '';
  document.getElementById('capacity-label').textContent = '0 / 0 bytes';
  document.getElementById('capacity-bar').style.width = '0%';
}

function getEncodeMode() {
  const checked = document.querySelector('input[name="encode-mode"]:checked');
  return checked ? checked.value : 'lsb';
}

async function updateCapacity() {
  if (!state.encodeFile) return;
  const form = new FormData();
  form.append('image', state.encodeFile);
  form.append('mode', getEncodeMode());
  try {
    const res = await fetch('/api/capacity', { method: 'POST', body: form });
    const data = await res.json();
    if (data.error) return;
    state.maxCapacity = data.capacity_bytes;
    updateCapacityUI();
  } catch (err) {
    console.error('capacity error', err);
  }
}

function updateCapacityUI() {
  const msgLen = new TextEncoder().encode(document.getElementById('encode-message').value || '').length;
  const cap = state.maxCapacity;
  document.getElementById('capacity-label').textContent = `${msgLen} / ${cap} bytes`;
  const pct = cap > 0 ? Math.min(100, (msgLen / cap) * 100) : 0;
  document.getElementById('capacity-bar').style.width = `${pct}%`;
  const bar = document.getElementById('capacity-bar');
  if (pct > 90) {
    bar.classList.remove('bg-cyan-500'); bar.classList.add('bg-rose-500');
  } else {
    bar.classList.remove('bg-rose-500'); bar.classList.add('bg-cyan-500');
  }
}

function handleMessageInput() {
  const msg = document.getElementById('encode-message').value;
  document.getElementById('message-char-count').textContent = `${msg.length} chars`;
  updateCapacityUI();
}

// ---------------------------------------------------------------------------
//  Decode Dropzone
// ---------------------------------------------------------------------------
function handleDecodeFile(file) {
  state.decodeFile = file;
  const reader = new FileReader();
  reader.onload = (e) => {
    document.getElementById('decode-dropzone-prompt').classList.add('hidden');
    document.getElementById('decode-dropzone-preview').classList.remove('hidden');
    document.getElementById('decode-preview-img').src = e.target.result;
    document.getElementById('decode-preview-name').textContent = file.name;
  };
  reader.readAsDataURL(file);
}

function clearDecodeImage(e) {
  e && e.stopPropagation();
  state.decodeFile = null;
  document.getElementById('decode-dropzone-prompt').classList.remove('hidden');
  document.getElementById('decode-dropzone-preview').classList.add('hidden');
  document.getElementById('decode-image-input').value = '';
}

// ---------------------------------------------------------------------------
//  Attack Dropzone
// ---------------------------------------------------------------------------
function handleAttackFile(file) {
  state.attackFile = file;
  const reader = new FileReader();
  reader.onload = (e) => {
    document.getElementById('attack-dropzone-prompt').classList.add('hidden');
    document.getElementById('attack-dropzone-preview').classList.remove('hidden');
    document.getElementById('attack-preview-img').src = e.target.result;
    document.getElementById('attack-preview-name').textContent = file.name;
  };
  reader.readAsDataURL(file);
}

function clearAttackImage(e) {
  e && e.stopPropagation();
  state.attackFile = null;
  document.getElementById('attack-dropzone-prompt').classList.remove('hidden');
  document.getElementById('attack-dropzone-preview').classList.add('hidden');
  document.getElementById('attack-image-input').value = '';
}

// ---------------------------------------------------------------------------
//  Attack Slider Config
// ---------------------------------------------------------------------------
function updateAttackSliders() {
  const type = document.getElementById('attack-type').value;
  const slider = document.getElementById('attack-intensity');
  const label = document.getElementById('attack-intensity-label');
  const valEl = document.getElementById('attack-intensity-val');

  const configs = {
    brightness: { min: -100, max: 100, step: 1, val: 15, label: 'Delta:' },
    noise: { min: 0, max: 50, step: 1, val: 5, label: 'Noise %:' },
    blur: { min: 1, max: 10, step: 0.5, val: 1.5, label: 'Sigma:' },
    jpeg: { min: 1, max: 100, step: 1, val: 50, label: 'Quality:' },
    rotate: { min: -45, max: 45, step: 1, val: 5, label: 'Degrees:' },
    crop: { min: 1, max: 40, step: 1, val: 10, label: 'Edge %:' },
  };

  const c = configs[type] || configs.brightness;
  slider.min = c.min;
  slider.max = c.max;
  slider.step = c.step;
  slider.value = c.val;
  label.textContent = c.label;

  // noise & crop intensity is fraction => convert for display
  if (type === 'noise' || type === 'crop') {
    valEl.textContent = `${c.val}%`;
  } else {
    valEl.textContent = c.val;
  }

  slider.oninput = () => {
    if (type === 'noise' || type === 'crop') {
      valEl.textContent = `${slider.value}%`;
    } else {
      valEl.textContent = slider.value;
    }
  };
}

// ---------------------------------------------------------------------------
//  ENCODE Submit
// ---------------------------------------------------------------------------
async function submitEncode() {
  if (!state.encodeFile) return alert('Please select a cover image first.');
  const message = document.getElementById('encode-message').value;
  if (!message) return alert('Please enter a secret message.');

  const btn = document.getElementById('btn-run-encode');
  const originalHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '<span class="animate-pulse">Processing...</span>';

  const form = new FormData();
  form.append('image', state.encodeFile);
  form.append('message', message);
  form.append('key', document.getElementById('encode-key').value || '');
  form.append('mode', getEncodeMode());

  try {
    const res = await fetch('/api/encode', { method: 'POST', body: form });
    const data = await res.json();
    if (data.error) {
      alert('Encode error: ' + data.error);
      return;
    }
    renderEncodeResult(data);
  } catch (err) {
    alert('Network error: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalHtml;
    if (window.lucide) lucide.createIcons();
  }
}

function renderEncodeResult(data) {
  // Metrics
  document.getElementById('metric-mse').textContent = data.metrics.mse;
  document.getElementById('metric-psnr').textContent = data.metrics.psnr;
  document.getElementById('metric-ssim').textContent = data.metrics.ssim;

  // Download link
  const dl = document.getElementById('btn-download-stego');
  const src = 'data:image/png;base64,' + data.stego_image_base64;
  dl.href = src;
  dl.classList.remove('hidden');

  // Comparison slider stego image
  document.getElementById('img-stego-view').src = src;

  // Animation trace
  state.animTrace = data.animation_trace;
  state.animStage = 1;
  animStop();
  renderAnimStage();
}

// ---------------------------------------------------------------------------
//  Comparison Slider Drag
// ---------------------------------------------------------------------------
function initComparisonSlider() {
  const container = document.getElementById('comparison-slider');
  const handle = document.getElementById('slider-handle');
  const clip = document.getElementById('img-cover-clip');
  if (!container || !handle || !clip) return;

  let dragging = false;

  const move = (clientX) => {
    const rect = container.getBoundingClientRect();
    let pct = ((clientX - rect.left) / rect.width) * 100;
    pct = Math.max(0, Math.min(100, pct));
    clip.style.width = pct + '%';
    handle.style.left = pct + '%';
  };

  handle.addEventListener('mousedown', () => { dragging = true; });
  window.addEventListener('mouseup', () => { dragging = false; });
  window.addEventListener('mousemove', (e) => { if (dragging) move(e.clientX); });

  // Touch support
  handle.addEventListener('touchstart', () => { dragging = true; });
  window.addEventListener('touchend', () => { dragging = false; });
  window.addEventListener('touchmove', (e) => {
    if (dragging && e.touches[0]) move(e.touches[0].clientX);
  });

  // Click anywhere on the container also moves it
  container.addEventListener('click', (e) => {
    if (e.target.closest('#slider-handle')) return;
    move(e.clientX);
  });
}

// ---------------------------------------------------------------------------
//  Bit Insertion Animation Engine
// ---------------------------------------------------------------------------
function setAnimStage(n) {
  state.animStage = n;
  for (let i = 1; i <= 4; i++) {
    const tab = document.getElementById(`stage-tab-${i}`);
    if (!tab) continue;
    if (i === n) {
      tab.className = 'p-2 rounded bg-cyan-500/10 border border-cyan-500/40 text-cyan-300';
    } else {
      tab.className = 'p-2 rounded bg-slate-950/60 border border-slate-800 text-slate-500';
    }
  }
  renderAnimStage();
}

function renderAnimStage() {
  const c = document.getElementById('anim-stage-container');
  const trace = state.animTrace;
  if (!c) return;
  if (!trace) {
    c.innerHTML = '<p class="text-slate-500 text-center italic">Run an encoding job to view the bit-level insertion animation.</p>';
    return;
  }

  const stage = state.animStage;

  if (stage === 1) {
    const bits = trace.sample_bits || [];
    const bitString = bits.map((b, i) =>
      `<span class="inline-block ${b == 1 ? 'text-cyan-300' : 'text-slate-500'}">${b}</span>`
    ).join('');
    c.innerHTML = `
      <div class="space-y-3 animate-fade">
        <p class="text-slate-300 text-[11px]">Stage 1 \u2014 Secret text converted to binary. First "${trace.sample_text}" characters:</p>
        <div class="flex items-center space-x-2 flex-wrap text-xs">
          <span class="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-100">"${escapeHtml(trace.sample_text)}"</span>
          <span class="text-slate-500">\u2192</span>
          <span class="text-cyan-400">UTF-8</span>
          <span class="text-slate-500">\u2192</span>
        </div>
        <div class="font-mono text-sm tracking-[0.15em] break-all p-2 bg-slate-900 rounded border border-slate-800">${bitString}</div>
      </div>`;
  } else if (stage === 2) {
    const px = (trace.original_pixels || []).slice(0, 8);
    const rows = px.map(p => `
      <div class="flex items-center justify-between text-[11px] py-0.5 border-b border-slate-800/60">
        <span class="text-slate-400">Px ${p.pixel} \u00b7 ${p.channel}</span>
        <span class="text-slate-200">${p.value}</span>
        <span class="text-slate-500 font-mono">${p.binary}</span>
      </div>`).join('');
    c.innerHTML = `
      <div class="space-y-2">
        <p class="text-slate-300 text-[11px]">Stage 2 \u2014 Inspecting sample cover-image pixels (8-bit RGB):</p>
        <div class="bg-slate-900 rounded border border-slate-800 p-2">${rows}</div>
      </div>`;
  } else if (stage === 3) {
    const mod = trace.modified_pixels || [];
    const rows = mod.map(p => `
      <div class="flex items-center justify-between text-[11px] py-0.5 border-b border-slate-800/60">
        <span class="text-slate-400">Px ${p.pixel} \u00b7 ${p.channel}</span>
        <span class="text-slate-500 font-mono">${(p.value ^ 1).toString(2).padStart(8, '0')} \u2192 <span class="text-cyan-300">${p.binary}</span></span>
        <span class="px-1.5 py-0.5 rounded ${p.embedded_bit == 1 ? 'bg-cyan-500/20 text-cyan-300' : 'bg-slate-700 text-slate-400'}">bit ${p.embedded_bit}</span>
      </div>`).join('');
    c.innerHTML = `
      <div class="space-y-2">
        <p class="text-slate-300 text-[11px]">Stage 3 \u2014 Message bits replace the LSB of each channel:</p>
        <div class="bg-slate-900 rounded border border-slate-800 p-2">${rows}</div>
      </div>`;
  } else if (stage === 4) {
    c.innerHTML = `
      <div class="space-y-3 text-center">
        <p class="text-slate-300 text-[11px]">Stage 4 \u2014 Stego-image assembled. All modified bits are visually imperceptible.</p>
        <div class="flex items-center justify-center space-x-3">
          <img src="${document.getElementById('img-stego-view').src}" class="h-20 rounded border border-cyan-500/40 shadow-lg shadow-cyan-500/10" alt="stego">
          <span class="text-emerald-400 text-2xl">\u2713</span>
        </div>
        <p class="text-emerald-400 text-[11px] font-mono">Stego canvas ready \u2014 export as lossless PNG.</p>
      </div>`;
  }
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
  } else {
    state.animPlaying = true;
    document.getElementById('anim-play-text').textContent = 'Pause';
    state.animTimer = setInterval(() => {
      if (state.animStage >= 4) {
        animStop();
        return;
      }
      setAnimStage(state.animStage + 1);
    }, 1200);
  }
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

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

// ---------------------------------------------------------------------------
//  DECODE Submit
// ---------------------------------------------------------------------------
async function submitDecode() {
  if (!state.decodeFile) return alert('Please select a stego-image first.');
  const mode = document.querySelector('input[name="decode-mode"]:checked').value;

  const form = new FormData();
  form.append('image', state.decodeFile);
  form.append('key', document.getElementById('decode-key').value || '');
  form.append('mode', mode);

  const box = document.getElementById('decode-result-box');
  const out = document.getElementById('decode-message-output');
  const badge = document.getElementById('decode-ecc-badge');

  out.textContent = 'Extracting...';

  try {
    const res = await fetch('/api/decode', { method: 'POST', body: form });
    const data = await res.json();
    box.classList.remove('hidden');

    if (data.error && !data.extracted_message) {
      out.textContent = data.error;
      out.classList.add('text-rose-400');
      badge.textContent = 'FAILED';
      badge.className = 'px-2 py-0.5 rounded text-[10px] bg-rose-500/20 text-rose-400 border border-rose-500/30';
      return;
    }

    out.classList.remove('text-rose-400');
    out.textContent = data.extracted_message || '(empty message)';
    if (data.ecc_success) {
      badge.textContent = 'ECC OK';
      badge.className = 'px-2 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
    } else {
      badge.textContent = 'ECC RECOVERED w/ ERRORS';
      badge.className = 'px-2 py-0.5 rounded text-[10px] bg-amber-500/20 text-amber-400 border border-amber-500/30';
    }
  } catch (err) {
    box.classList.remove('hidden');
    out.textContent = 'Network error: ' + err.message;
  }
}

// ---------------------------------------------------------------------------
//  BITPLANES Submit
// ---------------------------------------------------------------------------
async function submitBitplanes(input) {
  const file = input.files && input.files[0];
  if (!file) return;

  const grid = document.getElementById('bitplanes-grid');
  grid.querySelectorAll('.bitplane-placeholder').forEach(p => {
    p.querySelector('div').textContent = 'Loading...';
  });

  const form = new FormData();
  form.append('image', file);

  try {
    const res = await fetch('/api/bitplanes', { method: 'POST', body: form });
    const data = await res.json();
    if (data.error) {
      alert('Bitplane error: ' + data.error);
      return;
    }
    renderBitplanes(data.bitplanes);
  } catch (err) {
    alert('Network error: ' + err.message);
  }
}

function renderBitplanes(planes) {
  const labels = ['Bit 0 (LSB)', 'Bit 1', 'Bit 2', 'Bit 3', 'Bit 4', 'Bit 5', 'Bit 6', 'Bit 7 (MSB)'];
  const grid = document.getElementById('bitplanes-grid');
  grid.innerHTML = planes.map((p, i) => {
    const highlight = (i === 0 || i === 7);
    const labelColor = highlight ? 'text-cyan-400' : 'text-slate-300';
    return `
      <div class="text-center p-3 bg-slate-950/60 rounded-lg border border-slate-800 hover:border-cyan-500/40 transition-all">
        <p class="text-[11px] font-mono ${labelColor} font-bold mb-1">${labels[i]}</p>
        <img src="data:image/png;base64,${p}" class="w-full aspect-square rounded bg-slate-900 object-contain" alt="${labels[i]}">
      </div>`;
  }).join('');
}

// ---------------------------------------------------------------------------
//  ATTACK Submit
// ---------------------------------------------------------------------------
async function submitAttack() {
  if (!state.attackFile) return alert('Please select a stego-image to attack.');
  const type = document.getElementById('attack-type').value;
  const mode = document.querySelector('input[name="attack-mode"]:checked').value;
  const rawIntensity = parseFloat(document.getElementById('attack-intensity').value);

  // convert slider value to engine units
  let intensity = rawIntensity;
  if (type === 'noise') intensity = rawIntensity / 100;   // fraction
  if (type === 'crop') intensity = rawIntensity / 100;    // fraction

  const form = new FormData();
  form.append('image', state.attackFile);
  form.append('attack_type', type);
  form.append('intensity', intensity);
  form.append('mode', mode);
  form.append('key', document.getElementById('attack-key').value || '');

  const statusEl = document.getElementById('attack-recovery-status');
  statusEl.textContent = 'Attacking...';
  statusEl.className = 'px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400';

  try {
    const res = await fetch('/api/attack', { method: 'POST', body: form });
    const data = await res.json();
    if (data.error) {
      alert('Attack error: ' + data.error);
      statusEl.textContent = 'Error';
      return;
    }
    renderAttackResult(data, type, mode);
  } catch (err) {
    alert('Network error: ' + err.message);
  }
}

function renderAttackResult(data, type, mode) {
  // attacked image
  const img = document.getElementById('attacked-preview-img');
  img.src = 'data:image/png;base64,' + data.attacked_image_base64;
  img.classList.remove('hidden');
  document.getElementById('attacked-placeholder').classList.add('hidden');

  // metrics
  document.getElementById('attack-metric-mse').textContent = data.attack_metrics.mse;
  document.getElementById('attack-metric-psnr').textContent = data.attack_metrics.psnr;
  document.getElementById('attack-metric-ssim').textContent = data.attack_metrics.ssim;
  const berEl = document.getElementById('attack-metric-ber');
  if (berEl) berEl.textContent = (data.ber !== undefined) ? (data.ber * 100).toFixed(2) + '%' : '0.00%';

  // recovery
  const out = document.getElementById('attack-message-output');
  const status = document.getElementById('attack-recovery-status');
  const recovered = data.recovered_message || '';

  if (recovered) {
    out.classList.remove('text-rose-400');
    out.textContent = recovered;
    status.textContent = mode === 'robust' ? 'ROBUST RECOVERY OK' : 'RECOVERED';
    status.className = 'px-2 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
  } else {
    out.classList.add('text-rose-400');
    out.textContent = '\u26a0 Message could not be recovered after this attack (payload destroyed).';
    status.textContent = 'RECOVERY FAILED';
    status.className = 'px-2 py-0.5 rounded text-[10px] bg-rose-500/20 text-rose-400 border border-rose-500/30';
  }
}

// ---------------------------------------------------------------------------
//  INIT
// ---------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  setupDropzone('encode-dropzone', 'encode-image-input', handleEncodeFile);
  setupDropzone('decode-dropzone', 'decode-image-input', handleDecodeFile);
  setupDropzone('attack-dropzone', 'attack-image-input', handleAttackFile);

  initComparisonSlider();
  updateAttackSliders();

  if (window.lucide) lucide.createIcons();
});
