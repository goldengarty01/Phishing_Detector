// Full-page QR scanner: camera, image file, drag & drop, or paste.
const $ = id => document.getElementById(id);
const video = $('video');
let stream = null, timer = null;

function status(text, isError = false) {
  $('status').textContent = text;
  $('status').className = isError ? 'err' : '';
}

async function showResults(texts) {
  for (const t of texts) $('results').prepend(QR.render(await QR.check(t)));
}

async function scanBlob(blob) {
  status('Scanning…');
  const bmp = await createImageBitmap(blob).catch(() => null);
  if (!bmp) return status('That file is not an image.', true);
  const texts = QR.decodeAll(bmp, bmp.width, bmp.height);
  bmp.close();
  if (!texts.length) return status('No QR code found in that image. Try a sharper or closer picture.', true);
  status(texts.length > 1 ? `Found ${texts.length} QR codes.` : '');
  await showResults(texts);
}

async function scanFiles(files) {
  for (const f of files) if (f.type.startsWith('image/')) await scanBlob(f);
}

// ---- image file / drop / paste ----
$('file').onchange = e => { scanFiles([...e.target.files]); e.target.value = ''; };
const drop = $('drop');
['dragenter', 'dragover'].forEach(ev => document.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
document.addEventListener('dragleave', e => { if (!e.relatedTarget) drop.classList.remove('over'); });
document.addEventListener('drop', e => {
  e.preventDefault();
  drop.classList.remove('over');
  scanFiles([...e.dataTransfer.files]);
});
document.addEventListener('paste', e => {
  const files = [...e.clipboardData.items].filter(i => i.type.startsWith('image/')).map(i => i.getAsFile());
  if (files.length) scanFiles(files);
  else {
    const text = e.clipboardData.getData('text');
    if (text && QR.toUrl(text)) showResults([text]);   // pasted a link instead of an image: check it anyway
    else status('Clipboard has no image. Copy a screenshot of the QR code first.', true);
  }
});

// ---- camera ----
function stopCamera() {
  clearTimeout(timer);
  if (stream) stream.getTracks().forEach(t => t.stop());
  stream = null;
  $('videoBox').hidden = true;
  $('cam').textContent = '📷 Use camera';
}

function scanFrame() {
  if (!stream) return;
  if (video.readyState >= 2 && video.videoWidth) {
    const texts = QR.decodeAll(video, video.videoWidth, video.videoHeight, { max: 1, maxDim: 720, inversion: 'dontInvert' });
    if (texts.length) {
      stopCamera();
      status('QR code found.');
      showResults(texts);
      return;
    }
  }
  timer = setTimeout(scanFrame, 150);
}

$('cam').onclick = async () => {
  if (stream) return stopCamera();
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
  } catch (e) {
    return status(e.name === 'NotAllowedError'
      ? 'Camera permission was denied. Allow it from the camera icon in the address bar and try again.'
      : 'No camera available on this device.', true);
  }
  video.srcObject = stream;
  await video.play();
  $('videoBox').hidden = false;
  $('cam').textContent = '■ Stop camera';
  status('');
  scanFrame();
};

window.addEventListener('pagehide', stopCamera);
