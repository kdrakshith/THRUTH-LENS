// TruthLens Image Verification Client Script
// Strictly delegates all forensic computation, watermark decoding, and verification to the backend.

document.addEventListener('DOMContentLoaded', () => {
  const dropzone = document.getElementById('verify-dropzone');
  const fileInput = document.getElementById('verify-file-input');
  const promptBox = document.getElementById('verify-prompt');
  const previewBox = document.getElementById('verify-preview-container');
  const previewImg = document.getElementById('verify-image-preview');
  const fileNameSpan = document.getElementById('verify-file-name');
  const fileSizeSpan = document.getElementById('verify-file-size');
  const removeBtn = document.getElementById('verify-remove-btn');
  const startBtn = document.getElementById('start-verify-btn');

  const progressBox = document.getElementById('verify-progress-box');
  const progressBar = document.getElementById('verify-bar');
  const progressText = document.getElementById('verify-current-step');
  const progressPct = document.getElementById('verify-progress-pct');

  const resultsContainer = document.getElementById('verification-results');

  let selectedFile = null;
  let isProcessing = false;

  // Dynamically load registered images into Target Asset dropdown
  async function loadRegisteredTargets() {
    const targetSelect = document.getElementById('target-asset-select');
    if (!targetSelect) return;

    try {
      const res = await fetch('/api/registered-images');
      const data = await res.json();
      if (data.success && data.images && data.images.length > 0) {
        data.images.forEach(img => {
          const opt = document.createElement('option');
          opt.value = img.image_id;
          opt.textContent = `Compare against: ${img.image_id} (${img.filename})`;
          targetSelect.appendChild(opt);
        });
      }
    } catch (err) {
      console.warn('Failed to load registered targets list:', err);
    }
  }
  loadRegisteredTargets();
  // Silently pre-warm cloud server on page open to reduce cold-start failures
  fetch('/health').catch(() => {});

  // Dropzone click
  dropzone.addEventListener('click', (e) => {
    if (isProcessing) return;
    if (e.target.closest('#verify-remove-btn')) return;
    // Allow selecting the same file again without losing it if the picker is cancelled.
    fileInput.value = '';
    fileInput.click();
  });

  // Drag over effects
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

  // File input change
  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) {
      handleFileSelected(fileInput.files[0]);
    }
  });

  function handleFileSelected(file) {
    if (isProcessing) return;
    if (!file.type.startsWith('image/')) {
      alert('Please select an image file to authenticate.');
      return;
    }

    selectedFile = file;
    window.truthLensStoreSelectedImage?.(file).catch((err) => {
      console.warn('Could not share the selected image with Forensic Lab:', err);
    });
    fileNameSpan.innerText = file.name;
    fileSizeSpan.innerText = (file.size / (1024 * 1024)).toFixed(2) + ' MB';

    const reader = new FileReader();
    reader.onload = (e) => {
      previewImg.src = e.target.result;
      promptBox.classList.add('hidden');
      previewBox.classList.remove('hidden');
      startBtn.removeAttribute('disabled');
      resultsContainer.classList.add('hidden');
    };
    reader.readAsDataURL(file);
  }

  // Remove file
  removeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (isProcessing) return;
    selectedFile = null;
    window.truthLensClearSelectedImage?.().catch((err) => {
      console.warn('Could not clear the shared selected image:', err);
    });
    fileInput.value = '';
    promptBox.classList.remove('hidden');
    previewBox.classList.add('hidden');
    previewImg.src = '';
    startBtn.setAttribute('disabled', 'true');
    progressBox.classList.add('hidden');
    resultsContainer.classList.add('hidden');
  });

  // Start verification on Backend
  startBtn.addEventListener('click', async () => {
    if (!selectedFile || isProcessing) return;

    // Snapshot the chosen upload so all steps in this run use the exact same image.
    const fileForRun = selectedFile;
    isProcessing = true;
    dropzone.classList.add('opacity-60', 'pointer-events-none');

    startBtn.setAttribute('disabled', 'true');
    progressBox.classList.remove('hidden');
    resultsContainer.classList.add('hidden');

    // Trigger Cyber Holographic Laser Scan
    const scanBeam = document.getElementById('verify-scan-beam');
    const gridOverlay = document.getElementById('verify-grid-overlay');
    if (scanBeam) scanBeam.classList.remove('hidden');
    if (gridOverlay) gridOverlay.classList.remove('hidden');

    // Progress animation sequence reflecting server processing stages
    let progress = 10;
    progressBar.style.width = '10%';
    progressPct.innerText = '10%';

    const step1 = document.getElementById('step-1');
    const step2 = document.getElementById('step-2');
    const step3 = document.getElementById('step-3');
    const step4 = document.getElementById('step-4');

    [step1, step2, step3, step4].forEach(s => {
      s.className = 'flex items-center space-x-1.5 text-slate-500';
      s.querySelector('i').className = 'fa-regular fa-circle text-[10px]';
    });

    const progressTimer = setInterval(() => {
      if (progress < 90) {
        progress += 14;
        progressBar.style.width = progress + '%';
        progressPct.innerText = progress + '%';

        if (progress >= 25 && progress < 50) {
          progressText.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin mr-1"></i> Computing SHA-256 hash &amp; searching database...';
          step1.className = 'flex items-center space-x-1.5 text-cyan-400 font-semibold';
          step1.querySelector('i').className = 'fa-solid fa-circle-check text-[10px] text-emerald-400';
        } else if (progress >= 50 && progress < 70) {
          progressText.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin mr-1"></i> Checking SHA-256 integrity &amp; DL watermark...';
          step2.className = 'flex items-center space-x-1.5 text-cyan-400 font-semibold';
          step2.querySelector('i').className = 'fa-solid fa-circle-check text-[10px] text-emerald-400';
          step3.className = 'flex items-center space-x-1.5 text-indigo-400 font-semibold';
          step3.querySelector('i').className = 'fa-solid fa-circle-notch fa-spin text-[10px]';
        } else if (progress >= 70) {
          progressText.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin mr-1"></i> Generating ELA, noise heatmaps, copy-move &amp; PDF report...';
          step3.querySelector('i').className = 'fa-solid fa-circle-check text-[10px] text-emerald-400';
          step4.className = 'flex items-center space-x-1.5 text-blue-400 font-semibold';
          step4.querySelector('i').className = 'fa-solid fa-circle-notch fa-spin text-[10px]';
        }
      }
    }, 450);

    const formData = new FormData();
    formData.append('image', fileForRun);
    
    const targetSelect = document.getElementById('target-asset-select');
    if (targetSelect && targetSelect.value && targetSelect.value !== 'AUTO') {
      formData.append('target_image_id', targetSelect.value);
    }

    async function postVerifyWithRetry(payload) {
      const maxAttempts = 3;
      const transientStatuses = new Set([502, 503, 504]);
      let lastError = null;

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
          const response = await fetch('/api/verify', {
            method: 'POST',
            body: payload
          });
          const rawText = await response.text();
          let data = null;
          try {
            data = rawText ? JSON.parse(rawText) : null;
          } catch (_) {
            data = null;
          }

          if (transientStatuses.has(response.status) && attempt < maxAttempts) {
            progressText.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin mr-1"></i> Server waking up or busy (HTTP ${response.status}) &mdash; retrying (${attempt + 1}/${maxAttempts})...`;
            await fetch('/health').catch(() => {});
            await new Promise((r) => setTimeout(r, 2000 * attempt));
            continue;
          }

          return { response, data, rawText };
        } catch (err) {
          lastError = err;
          if (attempt < maxAttempts) {
            progressText.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin mr-1"></i> Reconnecting to server &mdash; retrying (${attempt + 1}/${maxAttempts})...`;
            await fetch('/health').catch(() => {});
            await new Promise((r) => setTimeout(r, 2000 * attempt));
            continue;
          }
          throw lastError;
        }
      }
      throw lastError || new Error('Verification request failed.');
    }

    try {
      const { response, data } = await postVerifyWithRetry(formData);

      clearInterval(progressTimer);

      if (!response.ok || !data || !data.success) {
        if (scanBeam) scanBeam.classList.add('hidden');
        if (gridOverlay) gridOverlay.classList.add('hidden');
        progressBox.classList.add('hidden');
        isProcessing = false;
        dropzone.classList.remove('opacity-60', 'pointer-events-none');
        startBtn.removeAttribute('disabled');
        const errMsg = (data && data.error)
          ? data.error
          : (response.status === 413
            ? 'Image file is too large (max 32 MB).'
            : `Server returned HTTP ${response.status}. Please wait a moment and try again.`);
        alert(errMsg);
        return;
      }

      // Finish progress bar
      progressBar.style.width = '100%';
      progressPct.innerText = '100%';
      progressText.innerHTML = '<i class="fa-solid fa-check text-emerald-400 mr-1"></i> Forensic verification completed successfully!';
      step4.className = 'flex items-center space-x-1.5 text-blue-400 font-semibold';
      step4.querySelector('i').className = 'fa-solid fa-circle-check text-[10px] text-emerald-400';

      // Render actual backend outputs onto the page
      renderVerificationResults(data);

      setTimeout(() => {
        if (scanBeam) scanBeam.classList.add('hidden');
        if (gridOverlay) gridOverlay.classList.add('hidden');
        progressBox.classList.add('hidden');
        resultsContainer.classList.remove('hidden');
        isProcessing = false;
        dropzone.classList.remove('opacity-60', 'pointer-events-none');
        startBtn.removeAttribute('disabled');
        resultsContainer.scrollIntoView({ behavior: 'smooth' });
      }, 500);

    } catch (err) {
      if (scanBeam) scanBeam.classList.add('hidden');
      if (gridOverlay) gridOverlay.classList.add('hidden');
      clearInterval(progressTimer);
      progressBox.classList.add('hidden');
      isProcessing = false;
      dropzone.classList.remove('opacity-60', 'pointer-events-none');
      startBtn.removeAttribute('disabled');
      console.error('Verification request error:', err);
      alert('Connection to the server was interrupted while processing this image (likely server wake-up or timeout). Please try again.');
    }
  });

  // Render backend results into UI
  function renderVerificationResults(data) {
    const isReg = data.is_registered;
    const regRecord = data.registered_image;
    const findings = data.findings || {};

    // Scenario banner
    const scenarioBanner = document.getElementById('scenario-banner');
    const scenarioText = document.getElementById('scenario-text');

    if (isReg) {
      scenarioBanner.className = 'flex items-center space-x-2 text-xs font-semibold px-3 py-1.5 rounded-lg bg-emerald-500/15 text-emerald-400 border border-emerald-500/30';
      scenarioText.innerHTML = `<i class="fa-solid fa-circle-check"></i> Scenario A: REGISTERED ASSET IDENTIFIED (${regRecord.image_id})`;
    } else {
      scenarioBanner.className = 'flex items-center space-x-2 text-xs font-semibold px-3 py-1.5 rounded-lg bg-amber-500/15 text-amber-400 border border-amber-500/30';
      scenarioText.innerHTML = `<i class="fa-solid fa-circle-info"></i> Scenario B: UNREGISTERED IMAGE (Independent Forensic Evaluation)`;
    }

    // Verdict badge and summary
    const verdictBadge = document.getElementById('verdict-badge');
    const verdictSummary = document.getElementById('verdict-summary');
    const verdictConf = document.getElementById('verdict-confidence');
    const resAnalysisId = document.getElementById('res-analysis-id');

    resAnalysisId.innerText = data.analysis_id;
    verdictConf.innerText = data.confidence_rating;
    verdictSummary.innerText = data.verdict_summary;
    verdictBadge.innerText = data.verdict.replace(/_/g, ' ');

    if (data.verdict.includes('AUTHENTIC') || data.verdict.includes('CLEAN')) {
      verdictBadge.className = 'badge-authentic px-3 py-1 rounded-full text-xs font-bold uppercase font-mono';
    } else if (data.verdict.includes('TAMPERED') || data.verdict.includes('MODIFIED')) {
      verdictBadge.className = 'badge-danger px-3 py-1 rounded-full text-xs font-bold uppercase font-mono';
    } else if (data.verdict.includes('SUSPICIOUS')) {
      verdictBadge.className = 'badge-warning px-3 py-1 rounded-full text-xs font-bold uppercase font-mono';
    } else {
      verdictBadge.className = 'badge-info px-3 py-1 rounded-full text-xs font-bold uppercase font-mono';
    }

    // PDF and Web Links
    document.getElementById('download-pdf-btn').href = data.report_pdf_url;
    document.getElementById('open-web-report-btn').href = data.web_report_url;

    // 1. Cryptographic SHA-256 Hash Rendering
    const querySha = data.query_sha256 || findings.query_sha256 || '--';
    const shaQueryElem = document.getElementById('res-query-sha256');
    const shaStatus = document.getElementById('res-sha256-status');
    const shaDetail = document.getElementById('res-sha256-detail');
    if (shaQueryElem) shaQueryElem.innerText = querySha;

    if (isReg && data.sha256_match) {
      if (shaStatus) {
        shaStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-emerald-400"></span><span class="font-semibold text-emerald-400">100% Cryptographic Match</span>';
      }
      if (shaDetail) {
        shaDetail.innerHTML = `<span class="text-emerald-400"><i class="fa-solid fa-check mr-1"></i>Bit-for-bit identical</span> to master ${regRecord.image_id}`;
      }
    } else if (isReg && !data.sha256_match) {
      if (shaStatus) {
        shaStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-rose-500"></span><span class="font-semibold text-rose-400">SHA-256 Mismatch (Altered)</span>';
      }
      if (shaDetail) {
        shaDetail.innerHTML = `<span class="text-rose-400"><i class="fa-solid fa-triangle-exclamation mr-1"></i>Digest altered</span> from master ${regRecord.image_id}`;
      }
    } else {
      if (shaStatus) {
        shaStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-slate-500"></span><span class="font-semibold text-slate-400">Unregistered Image</span>';
      }
      if (shaDetail) {
        shaDetail.innerText = 'No matching cryptographic record found in database.';
      }
    }

    // 2. Perceptual Hash (pHash) Rendering
    const phashStatus = document.getElementById('res-phash-status');
    const phashVal = document.getElementById('res-phash-val');
    const phashDetail = document.getElementById('res-phash-detail');
    const pSim = (data.phash_similarity !== undefined) ? data.phash_similarity : (findings.phash_similarity || 0);

    if (phashVal) phashVal.innerText = `${pSim}%`;
    if (isReg && data.sha256_match) {
      if (phashStatus) phashStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-emerald-400"></span><span class="font-semibold text-emerald-400">100% Visual Identity</span>';
      if (phashDetail) phashDetail.innerText = `Matched to registered asset ${regRecord.image_id}`;
    } else if (isReg) {
      if (phashStatus) phashStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-amber-400"></span><span class="font-semibold text-amber-300">Visual Correlation</span>';
      if (phashDetail) phashDetail.innerText = `Correlated with registered master ${regRecord.image_id}`;
    } else {
      if (phashStatus) phashStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-slate-500"></span><span class="font-semibold text-slate-400">No Visual Correlation</span>';
      if (phashDetail) phashDetail.innerText = 'Evaluated against registered master database';
    }

    // 3. Cryptographic Hash Comparison Banner
    const hashCompCard = document.getElementById('hash-comparison-card');
    if (hashCompCard) {
      if (isReg) {
        hashCompCard.classList.remove('hidden');
        document.getElementById('hash-comp-reg-id').innerText = regRecord.image_id;
        document.getElementById('hash-comp-query-sha').innerText = querySha;
        document.getElementById('hash-comp-master-sha').innerText = regRecord.sha256_hash || '--';

        const hashTitle = document.getElementById('hash-comp-title');
        const hashIcon = document.getElementById('hash-comp-icon');
        const hashDesc = document.getElementById('hash-comp-desc');
        const qBox = document.getElementById('hash-comp-query-box');
        const mBox = document.getElementById('hash-comp-master-box');

        if (data.sha256_match) {
          hashCompCard.className = 'glass-panel p-5 rounded-2xl border border-emerald-500/30 bg-emerald-950/15 space-y-3';
          hashIcon.className = 'fa-solid fa-circle-check text-emerald-400 text-base';
          hashTitle.className = 'text-xs font-bold uppercase tracking-wider font-mono text-emerald-400';
          hashTitle.innerText = 'SHA-256 Cryptographic Match: 100% Authentic & Intact';
          hashDesc.innerText = `The uploaded evidence file produces an identical SHA-256 digest to the master asset registered in the TruthLens database (${regRecord.image_id}). Zero byte modifications or alterations detected.`;
          qBox.className = 'p-3 rounded-xl bg-slate-950/80 border border-emerald-500/40 text-emerald-300 space-y-1';
          mBox.className = 'p-3 rounded-xl bg-slate-950/80 border border-emerald-500/40 text-emerald-300 space-y-1';
        } else {
          hashCompCard.className = 'glass-panel p-5 rounded-2xl border border-rose-500/40 bg-rose-950/20 space-y-3';
          hashIcon.className = 'fa-solid fa-triangle-exclamation text-rose-400 text-base';
          hashTitle.className = 'text-xs font-bold uppercase tracking-wider font-mono text-rose-400';
          hashTitle.innerText = 'ALERT: SHA-256 Hash Mismatch (Image Altered or Modified)';
          hashDesc.innerHTML = `TruthLens identified that this evidence corresponds to registered original asset <b>${regRecord.image_id}</b>, but its cryptographic SHA-256 digest does <b>NOT</b> match the registered master hash. Mathematical proof of alteration confirmed.`;
          qBox.className = 'p-3 rounded-xl bg-slate-950/80 border border-rose-500/40 text-rose-300 space-y-1';
          mBox.className = 'p-3 rounded-xl bg-slate-950/80 border border-emerald-500/40 text-emerald-300 space-y-1';
        }
      } else {
        hashCompCard.classList.add('hidden');
      }
    }

    // 4. DL Watermark
    const wm = findings.watermark || {};
    const wmStatus = document.getElementById('res-wm-status');
    const wmConf = document.getElementById('res-wm-conf');

    if (wm.watermark_detected && wm.is_intact) {
      wmStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-emerald-400"></span><span class="font-semibold text-emerald-400">Watermark Intact (100% Match)</span>';
      wmConf.innerText = `${wm.confidence}%`;
    } else if (wm.watermark_detected) {
      wmStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-amber-400"></span><span class="font-semibold text-amber-300">Degraded Signal (Tampered)</span>';
      wmConf.innerText = `${wm.confidence}%`;
    } else {
      wmStatus.innerHTML = '<span class="w-3 h-3 rounded-full bg-slate-500"></span><span class="font-semibold text-slate-400">No Watermark Recovered</span>';
      wmConf.innerText = `${wm.confidence || 0}%`;
    }

    // Side-by-side comparison (Scenario A)
    const compSection = document.getElementById('comparison-section');
    if (isReg && findings.comparison) {
      compSection.classList.remove('hidden');
      const comp = findings.comparison;
      document.getElementById('res-ssim-val').innerText = comp.ssim || '1.000';
      document.getElementById('res-altered-pct').innerText = `${comp.altered_percentage || '0.0'}%`;
      document.getElementById('comp-orig-id').innerText = regRecord.image_id;

      const origUrl = `/api/registered-preview/${regRecord.image_id}`;
      const queryUrl = data.query_image_url;

      document.getElementById('comp-orig-img').src = origUrl;
      document.getElementById('comp-query-img').src = queryUrl;
      document.getElementById('comp-diff-img').src = comp.diff_image_path ? `/static/uploads/forensic_cache/diff_${data.analysis_id}.jpg` : queryUrl;

      // Populate Interactive Split Comparison Slider
      const sliderOrig = document.getElementById('slider-orig-img');
      const sliderQuery = document.getElementById('slider-query-img');
      if (sliderOrig && sliderQuery) {
        sliderOrig.src = origUrl;
        sliderQuery.src = queryUrl;
      }

      // Comparison View Switcher Gestures (3-Column vs Split-Slider)
      const modeGrid = document.getElementById('comp-mode-grid');
      const modeSlider = document.getElementById('comp-mode-slider');
      const gridView = document.getElementById('comp-grid-view');
      const sliderView = document.getElementById('comp-slider-view');

      if (modeGrid && modeSlider && gridView && sliderView) {
        modeGrid.onclick = () => {
          gridView.classList.remove('hidden');
          sliderView.classList.add('hidden');
          modeGrid.className = 'px-2.5 py-1 rounded text-[11px] font-sans font-medium tab-active transition';
          modeSlider.className = 'px-2.5 py-1 rounded text-[11px] font-sans font-medium text-slate-400 hover:text-white transition';
        };
        modeSlider.onclick = () => {
          gridView.classList.add('hidden');
          sliderView.classList.remove('hidden');
          modeSlider.className = 'px-2.5 py-1 rounded text-[11px] font-sans font-medium tab-active transition';
          modeGrid.className = 'px-2.5 py-1 rounded text-[11px] font-sans font-medium text-slate-400 hover:text-white transition';
        };
      }
    } else {
      compSection.classList.add('hidden');
    }

    const overallFlagged = Boolean(
      data.verdict && (data.verdict.includes('SUSPICIOUS') || data.verdict.includes('TAMPERED') || data.verdict.includes('ANOMALY'))
    );

    function renderRegionSummary(containerId, imgEl, regions, cleanMessage) {
      const box = document.getElementById(containerId);
      if (!box) return;
      const list = Array.isArray(regions) ? regions : [];
      if (list.length === 0) {
        if (overallFlagged) {
          box.innerHTML = `<span class="px-2.5 py-1 rounded-lg bg-slate-900/80 border border-slate-700 text-slate-300"><i class="fa-solid fa-circle-info text-slate-400 mr-1"></i>${cleanMessage} <span class="text-amber-300/90">(Anomalies flagged in other layers)</span></span>`;
        } else {
          box.innerHTML = `<span class="px-2.5 py-1 rounded-lg bg-slate-900/80 border border-slate-800 text-slate-400"><i class="fa-solid fa-circle-check text-emerald-400 mr-1"></i>${cleanMessage}</span>`;
        }
        return;
      }
      const paint = () => {
        const w = imgEl?.naturalWidth || 1000;
        const h = imgEl?.naturalHeight || 1000;
        box.innerHTML = list.map((r, i) => {
          const cx = (r.x || 0) + (r.width || 0) / 2;
          const cy = (r.y || 0) + (r.height || 0) / 2;
          const vPos = cy < h / 3 ? 'Top' : (cy > (2 * h) / 3 ? 'Bottom' : 'Middle');
          const hPos = cx < w / 3 ? 'Left' : (cx > (2 * w) / 3 ? 'Right' : 'Center');
          const zone = (vPos === 'Middle' && hPos === 'Center') ? 'Center' : `${vPos}-${hPos}`;
          const tag = r.label ? `${r.label}` : `Region #${r.id || i + 1}`;
          return `<span class="px-2.5 py-1 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-200 font-mono text-[10px]"><i class="fa-solid fa-crosshairs text-amber-400 mr-1"></i><b>${tag}:</b> ${zone} (${r.x}, ${r.y}, ${r.width}&times;${r.height}px)</span>`;
        }).join('');
      };
      if (imgEl && !imgEl.complete) {
        imgEl.addEventListener('load', paint, { once: true });
      }
      paint();
    }

    // Heatmaps in Tabs
    // ELA
    const ela = findings.ela || {};
    const elaImgEl = document.getElementById('ela-visual-img');
    document.getElementById('ela-score').innerText = `${ela.anomaly_score || 0}/100`;
    elaImgEl.src = ela.image_url;
    document.getElementById('ela-explanation').innerText = ela.explanation || '';
    renderRegionSummary('ela-regions-summary', elaImgEl, ela.detected_regions, 'No localized compression mismatch detected by ELA.');

    const elaMarkedBadge = document.getElementById('ela-marked-badge');
    const elaMarkedText = document.getElementById('ela-marked-text');
    if (elaMarkedBadge && elaMarkedText) {
      if (ela.marked_regions_count && ela.marked_regions_count > 0) {
        elaMarkedBadge.classList.remove('hidden');
        elaMarkedText.innerText = `${ela.marked_regions_count} Edited Region${ela.marked_regions_count > 1 ? 's' : ''} Outlined`;
      } else {
        elaMarkedBadge.classList.add('hidden');
      }
    }

    // Noise
    const noise = findings.noise || {};
    const noiseImgEl = document.getElementById('noise-visual-img');
    document.getElementById('noise-score').innerText = `${noise.inconsistency_score || 0}/100`;
    noiseImgEl.src = noise.image_url;
    document.getElementById('noise-explanation').innerText = noise.explanation || '';
    renderRegionSummary('noise-regions-summary', noiseImgEl, noise.detected_regions, 'No localized sensor noise discrepancy detected.');

    const noiseMarkedBadge = document.getElementById('noise-marked-badge');
    const noiseMarkedText = document.getElementById('noise-marked-text');
    if (noiseMarkedBadge && noiseMarkedText) {
      if (noise.marked_regions_count && noise.marked_regions_count > 0) {
        noiseMarkedBadge.classList.remove('hidden');
        noiseMarkedText.innerText = `${noise.marked_regions_count} Anomaly Region${noise.marked_regions_count > 1 ? 's' : ''} Outlined`;
      } else {
        noiseMarkedBadge.classList.add('hidden');
      }
    }

    // Copy-Move
    const cm = findings.copymove || {};
    const cmImgEl = document.getElementById('copymove-visual-img');
    const cmCount = document.getElementById('copymove-count');
    if (cm.copymove_detected) {
      cmCount.className = 'font-bold text-rose-400 ml-1';
      cmCount.innerHTML = `${cm.match_count || 0} <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 ml-1 font-sans">Cloning Flagged</span>`;
    } else if (cm.has_markings || (cm.marked_regions_count && cm.marked_regions_count > 0)) {
      cmCount.className = 'font-bold text-amber-400 ml-1';
      cmCount.innerHTML = `${cm.marked_regions_count || 0} <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 ml-1 font-sans">Patches Marked</span>`;
    } else {
      cmCount.className = 'font-bold text-emerald-400 ml-1';
      cmCount.innerHTML = `${cm.match_count || 0} <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 ml-1 font-sans">Clean Baseline</span>`;
    }
    cmImgEl.src = cm.image_url;
    document.getElementById('copymove-explanation').innerText = cm.explanation || '';
    renderRegionSummary('copymove-regions-summary', cmImgEl, cm.detected_regions, 'No duplicated/cloned patch regions detected.');

    const cmMarkedBadge = document.getElementById('copymove-marked-badge');
    const cmMarkedText = document.getElementById('copymove-marked-text');
    if (cmMarkedBadge && cmMarkedText) {
      if (cm.copymove_detected) {
        cmMarkedBadge.classList.remove('hidden');
        cmMarkedText.innerText = `Cloned Source & Target Outlined`;
      } else if (cm.has_markings || (cm.marked_regions_count && cm.marked_regions_count > 0)) {
        cmMarkedBadge.classList.remove('hidden');
        cmMarkedText.innerText = `${cm.marked_regions_count} Altered Region(s) Outlined`;
      } else {
        cmMarkedBadge.classList.add('hidden');
      }
    }

    // AI
    const ai = findings.ai || {};
    const aiImgEl = document.getElementById('ai-visual-img');
    const aiScoreElem = document.getElementById('ai-score');
    const scoreVal = ai.manipulation_score || 0;
    if (scoreVal >= 50) {
      aiScoreElem.className = 'font-bold text-rose-400 ml-1';
      aiScoreElem.innerHTML = `${scoreVal}/100 <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 ml-1">Suspicious</span>`;
    } else {
      aiScoreElem.className = 'font-bold text-emerald-400 ml-1';
      aiScoreElem.innerHTML = `${scoreVal}/100 <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 ml-1">Normal Baseline</span>`;
    }
    aiImgEl.src = ai.heatmap_url;
    document.getElementById('ai-explanation').innerText = ai.explanation || '';
    renderRegionSummary('ai-regions-summary', aiImgEl, ai.detected_regions, 'No localized AI or spectral anomaly regions flagged.');

    const aiMarkedBadge = document.getElementById('ai-marked-badge');
    const aiMarkedText = document.getElementById('ai-marked-text');
    if (aiMarkedBadge && aiMarkedText) {
      if (ai.marked_regions_count && ai.marked_regions_count > 0) {
        aiMarkedBadge.classList.remove('hidden');
        aiMarkedText.innerText = `${ai.marked_regions_count} Anomaly Region${ai.marked_regions_count > 1 ? 's' : ''} Outlined`;
      } else {
        aiMarkedBadge.classList.add('hidden');
      }
    }

    // EXIF & Metadata
    const meta = findings.metadata || {};
    let cameraStr = meta.camera_display;
    if (!cameraStr) {
      const makeStr = meta.camera_make || 'Not Specified';
      const modelStr = meta.camera_model && meta.camera_model !== makeStr && !meta.camera_model.startsWith('Not Specified')
        ? ` ${meta.camera_model}`
        : '';
      cameraStr = `${makeStr}${modelStr}`.trim();
    }
    document.getElementById('exif-camera').innerText = cameraStr;
    document.getElementById('exif-timestamp').innerText = meta.date_time || 'Not Available';
    document.getElementById('exif-software').innerText = meta.software_name || 'None detected';
    document.getElementById('exif-time-mismatch').innerText = meta.timestamp_mismatch ? 'Flagged (Discrepancy detected)' : 'Normal';
    
    const swFlag = document.getElementById('exif-software-flag');
    if (meta.editing_software_detected) {
      swFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/30';
      swFlag.innerText = `Editor Detected (${meta.detected_software_category || 'Software'})`;
    } else if (meta.transit_detected) {
      swFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-blue-500/20 text-blue-300 border border-blue-500/30';
      swFlag.innerText = `${meta.transit_platform || 'Messaging'} Transit`;
    } else if (!meta.has_exif && !meta.has_metadata) {
      swFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-slate-800 text-slate-400 border border-slate-700';
      swFlag.innerText = 'No EXIF Metadata';
    } else if (!meta.has_exif && meta.has_metadata) {
      swFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30';
      swFlag.innerText = 'Container Metadata Found';
    } else {
      swFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30';
      swFlag.innerText = 'EXIF Intact (No Editor Flag)';
    }

    const transitBanner = document.getElementById('exif-transit-banner');
    const transitTitle = document.getElementById('exif-transit-title');
    const transitDesc = document.getElementById('exif-transit-desc');
    if (transitBanner && transitTitle && transitDesc) {
      if (meta.transit_detected) {
        transitBanner.classList.remove('hidden');
        transitTitle.innerText = `Platform Transit Identified: ${meta.transit_platform || 'Messaging / Social Media'}`;
        transitDesc.innerHTML = `${meta.transit_note} <br><span class="text-blue-400 font-medium"><i class="fa-solid fa-lightbulb mr-1"></i>Tip:</span> Direct cable transfers, AirDrop, Google Drive original uploads, or WhatsApp attachments sent as an uncompressed <b>'Document'</b> retain full camera metadata.`;
      } else {
        transitBanner.classList.add('hidden');
      }
    }

    const rawTags = meta.raw_tags || {};
    document.getElementById('exif-raw-tags').innerText = Object.keys(rawTags).length > 0
      ? JSON.stringify(rawTags, null, 2)
      : 'No embedded EXIF, XMP, or container metadata tags found in this image.';

    // Clean up any tab alert dots and auto-focus the highest-signal tab
    document.querySelectorAll('.forensic-tab-btn .tab-alert-dot').forEach(dot => dot.remove());

    const preferredTab = ai.is_suspicious ? 'tab-ai'
      : ela.is_suspicious ? 'tab-ela'
      : noise.is_suspicious ? 'tab-noise'
      : cm.copymove_detected ? 'tab-copymove'
      : 'tab-ela';
    activateForensicTab(preferredTab);
  }

  // Tab switching logic for Forensic Heatmaps
  const tabBtns = document.querySelectorAll('.forensic-tab-btn');
  const tabPanes = document.querySelectorAll('.forensic-tab-pane');

  function activateForensicTab(targetId) {
    tabBtns.forEach(b => {
      if (b.getAttribute('data-target') === targetId) {
        b.classList.add('tab-active', 'text-white');
        b.classList.remove('text-slate-400');
      } else {
        b.classList.remove('tab-active', 'text-white');
        b.classList.add('text-slate-400');
      }
    });

    tabPanes.forEach(pane => {
      if (pane.id === targetId) {
        pane.classList.remove('hidden');
      } else {
        pane.classList.add('hidden');
      }
    });
  }

  tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      activateForensicTab(btn.getAttribute('data-target'));
    });
  });

});
