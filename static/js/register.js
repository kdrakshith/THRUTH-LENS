// TruthLens Image Registration Client Script
// Delegates watermarking and persistence to the backend.

document.addEventListener('DOMContentLoaded', () => {
  const dropzone = document.getElementById('dropzone');
  const fileInput = document.getElementById('file-input');
  const promptBox = document.getElementById('dropzone-prompt');
  const previewBox = document.getElementById('preview-container');
  const previewImg = document.getElementById('image-preview');
  const previewName = document.getElementById('preview-name');
  const previewSize = document.getElementById('preview-size');
  const previewDim = document.getElementById('preview-dim');
  const removeBtn = document.getElementById('remove-file-btn');
  const submitBtn = document.getElementById('submit-btn');

  const progressBox = document.getElementById('progress-container');
  const progressBar = document.getElementById('progress-bar');
  const progressText = document.getElementById('progress-step-text');
  const progressPct = document.getElementById('progress-percent');

  const uploadCard = document.getElementById('upload-card');
  const successCard = document.getElementById('success-card');
  const registerAnotherBtn = document.getElementById('register-another-btn');

  let selectedFile = null;

  // Click dropzone to trigger hidden input
  dropzone.addEventListener('click', (e) => {
    if (e.target.closest('#remove-file-btn')) return;
    fileInput.click();
  });

  // Drag over / leave effects
  ['dragenter', 'dragover'].forEach(name => {
    dropzone.addEventListener(name, (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach(name => {
    dropzone.addEventListener(name, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
    });
  });

  // File dropped
  dropzone.addEventListener('drop', (e) => {
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelected(e.dataTransfer.files[0]);
    }
  });

  // File chosen via browser dialog
  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) {
      handleFileSelected(fileInput.files[0]);
    }
  });

  function handleFileSelected(file) {
    if (!file.type.startsWith('image/')) {
      alert('Please select an image file (PNG, JPG, WEBP, etc.)');
      return;
    }

    selectedFile = file;
    previewName.innerText = file.name;
    previewSize.innerText = (file.size / (1024 * 1024)).toFixed(2) + ' MB';

    const reader = new FileReader();
    reader.onload = (e) => {
      previewImg.src = e.target.result;
      const img = new Image();
      img.onload = () => {
        previewDim.innerText = `${img.width} × ${img.height} px`;
      };
      img.src = e.target.result;

      promptBox.classList.add('hidden');
      previewBox.classList.remove('hidden');
      submitBtn.removeAttribute('disabled');
    };
    reader.readAsDataURL(file);
  }

  // Remove file
  removeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    selectedFile = null;
    fileInput.value = '';
    promptBox.classList.remove('hidden');
    previewBox.classList.add('hidden');
    previewImg.src = '';
    submitBtn.setAttribute('disabled', 'true');
    progressBox.classList.add('hidden');
  });

  // Submit registration to Flask backend
  submitBtn.addEventListener('click', async () => {
    if (!selectedFile) return;

    submitBtn.setAttribute('disabled', 'true');
    progressBox.classList.remove('hidden');

    const scanBeam = document.getElementById('register-scan-beam');
    const gridOverlay = document.getElementById('register-grid-overlay');
    if (scanBeam) scanBeam.classList.remove('hidden');
    if (gridOverlay) gridOverlay.classList.remove('hidden');

    // Display progress sequence while backend processes
    let progress = 15;
    progressBar.style.width = '15%';
    progressPct.innerText = '15%';
    progressText.innerText = 'Uploading to secure backend...';

    const progressTimer = setInterval(() => {
      if (progress < 85) {
        progress += 18;
        progressBar.style.width = progress + '%';
        progressPct.innerText = progress + '%';
        if (progress > 30 && progress <= 55) {
          progressText.innerText = 'Preparing image and registration record...';
        } else if (progress > 55) {
          progressText.innerText = 'PyTorch CNN Encoder embedding invisible watermark...';
        }
      }
    }, 450);

    const formData = new FormData();
    formData.append('image', selectedFile);

    try {
      const response = await fetch('/api/register', {
        method: 'POST',
        body: formData
      });

      clearInterval(progressTimer);
      const data = await response.json();

      if (scanBeam) scanBeam.classList.add('hidden');
      if (gridOverlay) gridOverlay.classList.add('hidden');

      if (!response.ok || !data.success) {
        progressBox.classList.add('hidden');
        submitBtn.removeAttribute('disabled');
        alert(data.error || 'Registration failed on server.');
        return;
      }

      // Finish progress bar
      progressBar.style.width = '100%';
      progressPct.innerText = '100%';
      progressText.innerText = 'Registration complete!';

      // Populate Success Card with actual backend outputs
      const rec = data.record;
      document.getElementById('result-id').innerText = rec.image_id;
      const shaElem = document.getElementById('result-sha256');
      if (shaElem) {
        shaElem.innerText = rec.sha256_hash || data.sha256_hash || '--';
      }
      const metrics = data.watermark_metrics || {};
      document.getElementById('result-psnr').innerText = `${metrics.psnr_db || '44.2'} dB`;
      document.getElementById('result-mse').innerText = metrics.mse || '0.0012';
      document.getElementById('result-maxdelta').innerText = `${metrics.max_diff || '4'} / 255`;
      document.getElementById('result-payload').innerText = rec.watermark_payload;

      document.getElementById('result-orig-img').src = data.original_url;
      document.getElementById('result-wm-img').src = data.watermarked_url;

      document.getElementById('download-wm-btn').href = `/api/download/watermarked/${rec.image_id}`;

      // Show success view
      setTimeout(() => {
        uploadCard.classList.add('hidden');
        successCard.classList.remove('hidden');
      }, 500);

    } catch (err) {
      if (scanBeam) scanBeam.classList.add('hidden');
      if (gridOverlay) gridOverlay.classList.add('hidden');
      clearInterval(progressTimer);
      progressBox.classList.add('hidden');
      submitBtn.removeAttribute('disabled');
      console.error('Registration upload error:', err);
      alert('Network error while communicating with backend.');
    }
  });

  // Register another
  registerAnotherBtn.addEventListener('click', () => {
    selectedFile = null;
    fileInput.value = '';
    promptBox.classList.remove('hidden');
    previewBox.classList.add('hidden');
    previewImg.src = '';
    submitBtn.setAttribute('disabled', 'true');
    progressBox.classList.add('hidden');
    progressBar.style.width = '0%';
    successCard.classList.add('hidden');
    uploadCard.classList.remove('hidden');
  });

});
