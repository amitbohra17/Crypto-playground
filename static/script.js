// Elements
const techSel = document.getElementById("technique");
const modeSel = document.getElementById("mode");
const paramsDiv = document.getElementById("params");
const messageEl = document.getElementById("message");
const fileInput = document.getElementById("fileInput");
const actionBtn = document.getElementById("actionBtn");
const clearBtn = document.getElementById("clearBtn");
const outputEl = document.getElementById("output");
const copyBtn = document.getElementById("copyBtn");
const downloadBtn = document.getElementById("downloadBtn");
const themeToggle = document.getElementById("themeToggle");
const compressRow = document.getElementById("compressRow");
const compressCheckbox = document.getElementById("compress");

const rsaPrivate = document.getElementById("rsaPrivate");
const rsaPublic = document.getElementById("rsaPublic");
const genRsaBtn = document.getElementById("genRsaBtn");
const rsaKeySize = document.getElementById("rsa_key_size");
const signatureEl = document.getElementById("signature");
const signBtn = document.getElementById("signBtn");
const verifyBtn = document.getElementById("verifyBtn");
const downloadPriv = document.getElementById("downloadPriv");
const downloadPub = document.getElementById("downloadPub");

const overlay = document.getElementById("loadingOverlay");

// Bootstrap tooltips
const tooltipTriggerList = Array.from(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
tooltipTriggerList.forEach(el => new bootstrap.Tooltip(el));

// Theme — light by default, remember choice
(function initTheme() {
  const saved = localStorage.getItem("theme");
  const html = document.documentElement;
  html.setAttribute("data-bs-theme", saved || "light");
})();
themeToggle.addEventListener("click", () => {
  const html = document.documentElement;
  const current = html.getAttribute("data-bs-theme") || "light";
  const next = current === "light" ? "dark" : "light";
  html.setAttribute("data-bs-theme", next);
  localStorage.setItem("theme", next);
});

// Show/hide parameter blocks using data-techs attribute
function updateParamVisibility() {
  const t = techSel.value;
  const m = modeSel.value;
  const blocks = Array.from(paramsDiv.querySelectorAll('.param-block'));
  blocks.forEach(block => {
    const techs = block.getAttribute('data-techs') || '';
    const list = techs.split(/\s+/).filter(Boolean);
    // OTP pad shown only when decrypt
    if (list.includes('otp')) {
      block.classList.toggle('d-none', !(t === 'otp'));
      return;
    }
    const show = list.includes(t);
    block.classList.toggle('d-none', !show);
  });

  // Special case: OTP pad visible only for decrypt mode
  const otpPad = document.getElementById('otp_pad');
  if (otpPad) {
    const wrap = otpPad.closest('.param-block');
    if (wrap) wrap.classList.toggle('d-none', !(t === 'otp' && m === 'decrypt'));
  }

  // Compress checkbox visibility
  if (['aes','chacha20','blowfish','des3','hybrid'].includes(t) && m === 'encrypt') {
    compressRow.classList.remove('d-none');
  } else {
    compressRow.classList.add('d-none');
    compressCheckbox.checked = false;
  }
}

// Setup showPass button
function setupShowPass() {
  const showPass = document.getElementById("showPass");
  if (showPass) {
    showPass.addEventListener("click", (e) => {
      e.preventDefault();
      const pass = document.getElementById("passphrase");
      if (!pass) return;
      pass.type = pass.type === "password" ? "text" : "password";
      showPass.textContent = pass.type === "password" ? "Show" : "Hide";
    });
  }
}

updateParamVisibility();
setupShowPass();
techSel.addEventListener("change", () => { updateParamVisibility(); setupShowPass(); });
modeSel.addEventListener("change", () => { updateParamVisibility(); });

// File -> textarea helper
fileInput.addEventListener("change", async () => {
  if (fileInput.files.length === 0) return;
  const text = await fileInput.files[0].text();
  messageEl.value = text;
});

// Run action
async function runAction() {
  const t = techSel.value;
  const m = modeSel.value;

  const form = new FormData();
  form.append("technique", t);
  form.append("mode", m);
  form.append("message", messageEl.value);
  if (fileInput.files.length > 0) form.append("file", fileInput.files[0]);

  // Append parameters if present in DOM
  const caesar_shift = document.getElementById("caesar_shift");
  if (caesar_shift) form.append("caesar_shift", caesar_shift.value);
  const vigenere_key = document.getElementById("vigenere_key");
  if (vigenere_key) form.append("vigenere_key", vigenere_key.value);
  const rails = document.getElementById("rails");
  if (rails) form.append("rails", rails.value);
  const playfair_key = document.getElementById("playfair_key");
  if (playfair_key) form.append("playfair_key", playfair_key.value);
  const passphrase = document.getElementById("passphrase");
  if (passphrase) form.append("passphrase", passphrase.value);
  const sha_alg = document.getElementById("sha_alg");
  if (sha_alg) form.append("sha_alg", sha_alg.value);
  const otp_pad = document.getElementById("otp_pad");
  if (otp_pad) form.append("otp_pad", otp_pad.value);

  if (["aes","chacha20","blowfish","des3","hybrid"].includes(t) && m === "encrypt") {
    form.append("compress", compressCheckbox.checked ? "on" : "off");
  }
  if (["rsa","hybrid"].includes(t)) {
    form.append("rsa_private", rsaPrivate.value);
    form.append("rsa_public", rsaPublic.value);
  }

  overlay.classList.remove("d-none");
  actionBtn.disabled = true;
  actionBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-2"></i>Working…`;

  try {
    const res = await fetch("/process", { method: "POST", body: form });
    const data = await res.json();
    if (data.ok) {
      outputEl.value = data.output;
      if (data.pad_b64) outputEl.value += `\n\n--- OTP Pad (Base64) ---\n${data.pad_b64}`;
      outputEl.classList.remove("animate__animated","animate__fadeIn");
      void outputEl.offsetWidth;
      outputEl.classList.add("animate__animated","animate__fadeIn");
    } else {
      outputEl.value = `Error: ${data.error || "Unknown error"}`;
    }
  } catch (e) {
    outputEl.value = `Error: ${e}`;
  } finally {
    overlay.classList.add("d-none");
    actionBtn.disabled = false;
    actionBtn.innerHTML = `<i class="fa-solid fa-bolt me-2"></i>Run`;
  }
}
actionBtn.addEventListener("click", runAction);

// Clear
function clearAll() {
  messageEl.value = "";
  fileInput.value = "";
  outputEl.value = "";
}
clearBtn.addEventListener("click", clearAll);

// Copy
copyBtn.addEventListener("click", async () => {
  if (!outputEl.value) return;
  await navigator.clipboard.writeText(outputEl.value);
  const t = bootstrap.Tooltip.getOrCreateInstance(copyBtn);
  copyBtn.setAttribute("data-bs-title", "Copied!");
  t.setContent({ '.tooltip-inner': 'Copied!' });
  t.show();
  setTimeout(() => { t.hide(); copyBtn.setAttribute("data-bs-title", "Copy to clipboard"); }, 1000);
});

// Download (client-side)
downloadBtn.addEventListener("click", () => {
  if (!outputEl.value) return;
  const t = techSel.value, m = modeSel.value;
  const blob = new Blob([outputEl.value], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${t}-${m}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

// RSA helpers
genRsaBtn.addEventListener("click", async () => {
  const fd = new FormData();
  fd.append("bits", rsaKeySize.value);
  const res = await fetch("/rsa/generate", { method:"POST", body: fd });
  const data = await res.json();
  if (data.ok) {
    rsaPrivate.value = data.private;
    rsaPublic.value = data.public;
  } else {
    alert(data.error || "Key generation failed.");
  }
});
signBtn.addEventListener("click", async () => {
  const fd = new FormData();
  fd.append("message", messageEl.value);
  fd.append("rsa_private", rsaPrivate.value);
  const res = await fetch("/sign", { method:"POST", body: fd });
  const data = await res.json();
  if (data.ok) signatureEl.value = data.signature;
  else signatureEl.value = `Error: ${data.error}`;
});
verifyBtn.addEventListener("click", async () => {
  const fd = new FormData();
  fd.append("message", messageEl.value);
  fd.append("rsa_public", rsaPublic.value);
  fd.append("signature", signatureEl.value);
  const res = await fetch("/verify", { method:"POST", body: fd });
  const data = await res.json();
  if (data.ok) signatureEl.value = data.valid ? "✅ Signature is VALID" : "❌ Signature is INVALID";
  else signatureEl.value = `Error: ${data.error}`;
});

// PEM download buttons
downloadPriv.addEventListener("click", (e) => {
  e.preventDefault();
  if (!rsaPrivate.value) return;
  const blob = new Blob([rsaPrivate.value], {type:"text/plain"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = "private_key.pem"; a.click();
  URL.revokeObjectURL(url);
});
downloadPub.addEventListener("click", (e) => {
  e.preventDefault();
  if (!rsaPublic.value) return;
  const blob = new Blob([rsaPublic.value], {type:"text/plain"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = "public_key.pem"; a.click();
  URL.revokeObjectURL(url);
});
