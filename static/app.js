const techSel = document.getElementById("technique");
const modeSel = document.getElementById("mode");
const paramsDiv = document.getElementById("params");
const messageEl = document.getElementById("message");
const fileInput = document.getElementById("fileInput");
const actionBtn = document.getElementById("actionBtn");
const clearBtn = document.getElementById("clearBtn");
const outputEl = document.getElementById("output");
const copyBtn = document.getElementById("copyBtn");
const downloadLink = document.getElementById("downloadLink");
const themeToggle = document.getElementById("themeToggle");

const rsaPrivate = document.getElementById("rsaPrivate");
const rsaPublic = document.getElementById("rsaPublic");
const genRsaBtn = document.getElementById("genRsaBtn");
const rsaKeySize = document.getElementById("rsa_key_size");
const signatureEl = document.getElementById("signature");
const signBtn = document.getElementById("signBtn");
const verifyBtn = document.getElementById("verifyBtn");
const downloadPriv = document.getElementById("downloadPriv");
const downloadPub = document.getElementById("downloadPub");
const compressCheckbox = document.getElementById("compress");
const compressRow = document.getElementById("compressRow");

function passStrengthHtml(id) {
  return `
    <div class="mt-2">
      <div class="form-text">Use a strong passphrase (length + mix of types).</div>
    </div>`;
}

function paramTemplate() {
  const t = techSel.value;
  const m = modeSel.value;
  let html = "";
  if (["aes","chacha20","blowfish","des3"].includes(t)) {
    html += `
      <div class="row g-3 mt-1">
        <div class="col-md-8">
          <label class="form-label">Passphrase</label>
          <input type="password" class="form-control" id="passphrase" placeholder="Strong passphrase">
        </div>
        <div class="col-md-4 d-flex align-items-end">
          <button class="btn btn-outline-secondary w-100" id="showPass">Show</button>
        </div>
      </div>
      ${passStrengthHtml("passphrase")}
    `;
  }
  if (t === "caesar") {
    html += `
      <div class="row g-3 mt-1"><div class="col-md-6">
        <label class="form-label">Shift</label>
        <input type="number" class="form-control" id="caesar_shift" value="3"></div></div>`;
  }
  if (t === "vigenere") {
    html += `
      <div class="row g-3 mt-1"><div class="col-md-8">
        <label class="form-label">Key (letters recommended)</label>
        <input type="text" class="form-control" id="vigenere_key" placeholder="e.g., CRYPTO"></div></div>`;
  }
  if (t === "railfence") {
    html += `
      <div class="row g-3 mt-1"><div class="col-md-6">
        <label class="form-label">Rails</label>
        <input type="number" class="form-control" id="rails" value="3" min="2"></div></div>`;
  }
  if (t === "playfair") {
    html += `
      <div class="row g-3 mt-1"><div class="col-md-8">
        <label class="form-label">Keyword (I/J merged)</label>
        <input type="text" class="form-control" id="playfair_key" placeholder="e.g., MONARCHY"></div></div>`;
  }
  if (t === "rsa") {
    html += `<div class="alert alert-secondary mt-2">
      <div><strong>Encrypt:</strong> requires Public Key. <strong>Decrypt:</strong> requires Private Key.</div>
    </div>`;
  }
  if (t === "hybrid") {
    html += `<div class="alert alert-info mt-2">
      Uses AES-256-GCM; AES key is wrapped with RSA-OAEP.
    </div>`;
  }
  if (t === "sha") {
    html += `
      <div class="row g-3 mt-1">
        <div class="col-md-6">
          <label class="form-label">Algorithm</label>
          <select id="sha_alg" class="form-select">
            <option value="sha1">SHA-1</option>
            <option value="sha256" selected>SHA-256</option>
            <option value="sha512">SHA-512</option>
            <option value="md5">MD5</option>
          </select>
        </div>
      </div>`;
  }
  if (t === "otp" && m === "decrypt") {
    html += `
      <div class="row g-3 mt-1">
        <div class="col-12">
          <label class="form-label">Pad (Base64)</label>
          <textarea class="form-control mono small" id="otp_pad" rows="2" placeholder="Paste the Base64 pad here"></textarea>
        </div>
      </div>`;
  }
  return html;
}

function refreshParams() {
  paramsDiv.innerHTML = paramTemplate();
  const showPass = document.getElementById("showPass");
  if (showPass) {
    showPass.addEventListener("click", (e) => {
      e.preventDefault();
      const pass = document.getElementById("passphrase");
      pass.type = pass.type === "password" ? "text" : "password";
      showPass.textContent = pass.type === "password" ? "Show" : "Hide";
    });
  }
  // Show compression checkbox for AEAD & Hybrid
  if (["aes","chacha20","blowfish","des3","hybrid"].includes(techSel.value) && modeSel.value === "encrypt") {
    compressRow.style.display = "";
  } else {
    compressRow.style.display = "none";
    compressCheckbox.checked = false;
  }
}

async function runAction() {
  const t = techSel.value;
  const m = modeSel.value;

  const form = new FormData();
  form.append("technique", t);
  form.append("mode", m);
  form.append("message", messageEl.value);
  if (fileInput.files.length > 0) form.append("file", fileInput.files[0]);
  if (document.getElementById("caesar_shift")) form.append("caesar_shift", document.getElementById("caesar_shift").value);
  if (document.getElementById("vigenere_key")) form.append("vigenere_key", document.getElementById("vigenere_key").value);
  if (document.getElementById("rails")) form.append("rails", document.getElementById("rails").value);
  if (document.getElementById("playfair_key")) form.append("playfair_key", document.getElementById("playfair_key").value);
  if (document.getElementById("passphrase")) form.append("passphrase", document.getElementById("passphrase").value);
  if (document.getElementById("sha_alg")) form.append("sha_alg", document.getElementById("sha_alg").value);
  if (document.getElementById("otp_pad")) form.append("otp_pad", document.getElementById("otp_pad").value);
  if (["aes","chacha20","blowfish","des3","hybrid"].includes(t) && m === "encrypt") {
    form.append("compress", compressCheckbox.checked ? "on" : "off");
  }
  if (["rsa","hybrid"].includes(t)) {
    form.append("rsa_private", rsaPrivate.value);
    form.append("rsa_public", rsaPublic.value);
  }

  actionBtn.disabled = true;
  actionBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Working...`;
  try {
    const res = await fetch("/process", { method: "POST", body: form });
    const data = await res.json();
    if (data.ok) {
      outputEl.value = data.output;
      downloadLink.href = `/download?filename=${encodeURIComponent(t + "-" + m + ".txt")}&content=${encodeURIComponent(data.output)}`;
      if (data.pad_b64) {
        outputEl.value += `\n\n--- OTP Pad (Base64) ---\n${data.pad_b64}`;
      }
    } else {
      outputEl.value = `Error: ${data.error || "Unknown error"}`;
      downloadLink.href = "#";
    }
  } catch (e) {
    outputEl.value = `Error: ${e}`;
  } finally {
    actionBtn.disabled = false;
    actionBtn.innerHTML = `<i class="fa-solid fa-play"></i> Run`;
  }
}

function clearAll() {
  messageEl.value = "";
  fileInput.value = "";
  outputEl.value = "";
  downloadLink.href = "#";
}

copyBtn.addEventListener("click", async () => {
  if (!outputEl.value) return;
  await navigator.clipboard.writeText(outputEl.value);
  copyBtn.innerHTML = `<i class="fa-solid fa-check"></i> Copied`;
  setTimeout(() => (copyBtn.innerHTML = `<i class="fa-solid fa-copy"></i> Copy`), 1200);
});

actionBtn.addEventListener("click", runAction);
clearBtn.addEventListener("click", clearAll);
techSel.addEventListener("change", refreshParams);
modeSel.addEventListener("change", refreshParams);
refreshParams();

fileInput.addEventListener("change", async () => {
  if (fileInput.files.length === 0) return;
  const file = fileInput.files[0];
  const text = await file.text();
  messageEl.value = text;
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
  if (data.ok) {
    signatureEl.value = data.signature;
  } else {
    signatureEl.value = `Error: ${data.error}`;
  }
});

verifyBtn.addEventListener("click", async () => {
  const fd = new FormData();
  fd.append("message", messageEl.value);
  fd.append("rsa_public", rsaPublic.value);
  fd.append("signature", signatureEl.value);
  const res = await fetch("/verify", { method:"POST", body: fd });
  const data = await res.json();
  if (data.ok) {
    signatureEl.value = data.valid ? "✅ Signature is VALID" : "❌ Signature is INVALID";
  } else {
    signatureEl.value = `Error: ${data.error}`;
  }
});

// Key downloads
downloadPriv.addEventListener("click", (e) => {
  e.preventDefault();
  if (!rsaPrivate.value) return;
  const blob = new Blob([rsaPrivate.value], {type: "text/plain"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = "private_key.pem"; a.click();
  URL.revokeObjectURL(url);
});
downloadPub.addEventListener("click", (e) => {
  e.preventDefault();
  if (!rsaPublic.value) return;
  const blob = new Blob([rsaPublic.value], {type: "text/plain"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = "public_key.pem"; a.click();
  URL.revokeObjectURL(url);
});

// Theme toggle
themeToggle.addEventListener("click", () => {
  const html = document.documentElement;
  const current = html.getAttribute("data-bs-theme") || "light";
  const next = current === "light" ? "dark" : "light";
  html.setAttribute("data-bs-theme", next);
});
