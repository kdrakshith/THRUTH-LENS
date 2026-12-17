// TruthLens Forensic Lab Client Script
// Delegates all mathematical image forensics to the Flask backend.

document.addEventListener('DOMContentLoaded', () => {
  const dropzone = document.getElementById('forensic-dropzone');
  const fileInput = document.getElementById('forensic-file-input');
  const promptBox = document.getElementById('forensic-prompt');
  const previewBox = document.getElementById('forensic-preview-container');
  const previewImg = document.getElementById('forensic-image-preview');
  const fileNameSpan = document.getElementById('forensic-file-name');
  const fileSizeSpan = document.getElementById('forensic-file-size');
  const removeBtn = document.getElementById('forensic-remove-btn');
  const startBtn = document.getElementById('start-forensic-btn');
  const spinnerBox = document.getElementById('forensic-spinner');
  const resultsBox = document.getElementById('forensic-results-container');

  let selectedFile = null;

  dropzone.addEventListener('click', (e) => {
    if (e.target.closest('#forensic-remove-btn')) return;
    fileInput.click();
  });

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

  dropzone.addEventListener('drop', (e) => {
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelected(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) {
      handleFileSelected(fileInput.files[0]);
    }
  });

  function handleFileSelected(file) {
    if (!file.type.startsWith('image/')) {
      alert('Please select an image file to analyze.');
      return;
    }

    selectedFile = file;
    window.truthLensStoreSelectedImage?.(file).catch((err) => {
      console.warn('Could not share the selected image with Verify & Authenticate:', err);
    });
    fileNameSpan.innerText = file.name;
    fileSizeSpan.innerText = (file.size / (1024 * 1024)).toFixed(2) + ' MB';

    const reader = new FileReader();
    reader.onload = (e) => {
      previewImg.src = e.target.result;
      promptBox.classList.add('hidden');
      previewBox.classList.remove('hidden');
      startBtn.removeAttribute('disabled');
      resultsBox.classList.add('hidden');
    };
    reader.readAsDataURL(file);
  }

  // Reuse the exact file previously chosen on Verify & Authenticate.
  window.truthLensGetSelectedImage?.().then((file) => {
    if (file && !selectedFile) handleFileSelected(file);
  }).catch((err) => {
    console.warn('Could not restore the shared selected image:', err);
  });

  removeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    selectedFile = null;
    window.truthLensClearSelectedImage?.().catch((err) => {
      console.warn('Could not clear the shared selected image:', err);
    });
    fileInput.value = '';
    promptBox.classList.remove('hidden');
    previewBox.classList.add('hidden');
    previewImg.src = '';
    startBtn.setAttribute('disabled', 'true');
    spinnerBox.classList.add('hidden');
    resultsBox.classList.add('hidden');
  });

  startBtn.addEventListener('click', async () => {
    if (!selectedFile) return;

    startBtn.setAttribute('disabled', 'true');
    spinnerBox.classList.remove('hidden');
    resultsBox.classList.add('hidden');

    const scanBeam = document.getElementById('forensic-scan-beam');
    const gridOverlay = document.getElementById('forensic-grid-overlay');
    if (scanBeam) scanBeam.classList.remove('hidden');
    if (gridOverlay) gridOverlay.classList.remove('hidden');

    const formData = new FormData();
    formData.append('image', selectedFile);

    try {
      const response = await fetch('/api/verify', {
        method: 'POST',
        body: formData
      });

      const data = await response.json();
      spinnerBox.classList.add('hidden');
      startBtn.removeAttribute('disabled');
      if (scanBeam) scanBeam.classList.add('hidden');
      if (gridOverlay) gridOverlay.classList.add('hidden');

      if (!response.ok || !data.success) {
        alert(data.error || 'Server error running forensic analysis.');
        return;
      }

      renderForensicResults(data);
      resultsBox.classList.remove('hidden');
      resultsBox.scrollIntoView({ behavior: 'smooth' });

    } catch (err) {
      if (scanBeam) scanBeam.classList.add('hidden');
      if (gridOverlay) gridOverlay.classList.add('hidden');
      spinnerBox.classList.add('hidden');
      startBtn.removeAttribute('disabled');
      console.error('Forensic test error:', err);
      alert('Network error communicating with forensic backend.');
    }
  });

  function renderForensicResults(data) {
    const findings = data.findings || {};

    // Verdict Banner
    const verdictBadge = document.getElementById('f-verdict-badge');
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

    document.getElementById('f-confidence').innerText = data.confidence_rating;
    document.getElementById('f-verdict-summary').innerText = data.verdict_summary;
    document.getElementById('f-pdf-link').href = data.report_pdf_url;

    const overallFlagged = Boolean(
      data.verdict && (data.verdict.includes('SUSPICIOUS') || data.verdict.includes('TAMPERED') || data.verdict.includes('ANOMALY'))
    );

    function renderForensicRegions(containerId, imgEl, regions, cleanMessage) {
      const box = document.getElementById(containerId);
      if (!box) return;
      const list = Array.isArray(regions) ? regions : [];
      if (list.length === 0) {
        if (overallFlagged) {
          box.innerHTML = `<span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300"><i class="fa-solid fa-circle-info text-slate-400 mr-1"></i>${cleanMessage} (see flagged layers)</span>`;
        } else {
          box.innerHTML = `<span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400"><i class="fa-solid fa-circle-check text-emerald-400 mr-1"></i>${cleanMessage}</span>`;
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
          const tag = r.label ? `${r.label}` : `#${r.id || i + 1}`;
          return `<span class="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-200 font-mono"><i class="fa-solid fa-crosshairs text-amber-400 mr-1"></i>${tag}: ${zone}</span>`;
        }).join('');
      };
      if (imgEl && !imgEl.complete) {
        imgEl.addEventListener('load', paint, { once: true });
      }
      paint();
    }

    // ELA
    const ela = findings.ela || {};
    const fElaImg = document.getElementById('f-ela-img');
    document.getElementById('f-ela-score').innerText = `${ela.anomaly_score || 0}/100`;
    fElaImg.src = ela.image_url;
    document.getElementById('f-ela-desc').innerText = ela.explanation || '';
    renderForensicRegions('f-ela-regions-summary', fElaImg, ela.detected_regions, 'No localized ELA edit region flagged');

    const fElaBadge = document.getElementById('f-ela-marked-badge');
    const fElaCount = document.getElementById('f-ela-marked-count');
    if (fElaBadge && fElaCount) {
      if (ela.marked_regions_count && ela.marked_regions_count > 0) {
        fElaBadge.classList.remove('hidden');
        fElaCount.innerText = ela.marked_regions_count;
      } else {
        fElaBadge.classList.add('hidden');
      }
    }

    // Noise
    const noise = findings.noise || {};
    const fNoiseImg = document.getElementById('f-noise-img');
    document.getElementById('f-noise-score').innerText = `${noise.inconsistency_score || 0}/100`;
    fNoiseImg.src = noise.image_url;
    document.getElementById('f-noise-desc').innerText = noise.explanation || '';
    renderForensicRegions('f-noise-regions-summary', fNoiseImg, noise.detected_regions, 'No localized noise anomaly flagged');

    const fNoiseBadge = document.getElementById('f-noise-marked-badge');
    const fNoiseCount = document.getElementById('f-noise-marked-count');
    if (fNoiseBadge && fNoiseCount) {
      if (noise.marked_regions_count && noise.marked_regions_count > 0) {
        fNoiseBadge.classList.remove('hidden');
        fNoiseCount.innerText = noise.marked_regions_count;
      } else {
        fNoiseBadge.classList.add('hidden');
      }
    }

    // Copy-Move
    const cm = findings.copymove || {};
    const fCmImg = document.getElementById('f-copymove-img');
    const fCmBadge = document.getElementById('f-copymove-badge');
    const fCmCount = document.getElementById('f-copymove-count');
    const fCmMarkedBadge = document.getElementById('f-copymove-marked-badge');
    if (cm.copymove_detected) {
      if (fCmBadge) fCmBadge.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-rose-400';
      if (fCmCount) {
        fCmCount.className = 'font-bold text-rose-400';
        fCmCount.innerHTML = `${cm.match_count || 0} <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 ml-1 font-sans">Cloning Flagged</span>`;
      }
      if (fCmMarkedBadge) fCmMarkedBadge.classList.remove('hidden');
    } else if (cm.has_markings || (cm.marked_regions_count && cm.marked_regions_count > 0)) {
      if (fCmBadge) fCmBadge.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-amber-400';
      if (fCmCount) {
        fCmCount.className = 'font-bold text-amber-400';
        fCmCount.innerHTML = `${cm.marked_regions_count || 0} <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 ml-1 font-sans">Patches Marked</span>`;
      }
      if (fCmMarkedBadge) fCmMarkedBadge.classList.remove('hidden');
    } else {
      if (fCmBadge) fCmBadge.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-emerald-400';
      if (fCmCount) {
        fCmCount.className = 'font-bold text-emerald-400';
        fCmCount.innerHTML = `${cm.match_count || 0} <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 ml-1 font-sans">Clean</span>`;
      }
      if (fCmMarkedBadge) fCmMarkedBadge.classList.add('hidden');
    }
    fCmImg.src = cm.image_url;
    document.getElementById('f-copymove-desc').innerText = cm.explanation || '';
    renderForensicRegions('f-copymove-regions-summary', fCmImg, cm.detected_regions, 'No cloned region flagged');

    // AI
    const ai = findings.ai || {};
    const fAiImg = document.getElementById('f-ai-img');
    const aiScoreElem = document.getElementById('f-ai-score');
    const aiBadgeElem = document.getElementById('f-ai-badge');
    const fScore = ai.manipulation_score || 0;
    if (fScore >= 50) {
      if (aiBadgeElem) aiBadgeElem.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-rose-400';
      aiScoreElem.className = 'font-bold text-rose-400';
      aiScoreElem.innerHTML = `${fScore}/100 <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 ml-1">Suspicious</span>`;
    } else {
      if (aiBadgeElem) aiBadgeElem.className = 'text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-emerald-400';
      aiScoreElem.className = 'font-bold text-emerald-400';
      aiScoreElem.innerHTML = `${fScore}/100 <span class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 ml-1">Normal Baseline</span>`;
    }
    fAiImg.src = ai.heatmap_url;
    document.getElementById('f-ai-desc').innerText = ai.explanation || '';
    renderForensicRegions('f-ai-regions-summary', fAiImg, ai.detected_regions, 'No AI / spectral anomaly region flagged');

    const fAiMarkedBadge = document.getElementById('f-ai-marked-badge');
    const fAiMarkedCount = document.getElementById('f-ai-marked-count');
    if (fAiMarkedBadge && fAiMarkedCount) {
      if (ai.marked_regions_count && ai.marked_regions_count > 0) {
        fAiMarkedBadge.classList.remove('hidden');
        fAiMarkedCount.innerText = ai.marked_regions_count;
      } else {
        fAiMarkedBadge.classList.add('hidden');
      }
    }

    // Metadata & EXIF Provenance
    const meta = findings.metadata || {};
    let cameraStr = meta.camera_display;
    if (!cameraStr) {
      const makeStr = meta.camera_make || 'Not Specified';
      const modelStr = meta.camera_model && meta.camera_model !== makeStr && !meta.camera_model.startsWith('Not Specified')
        ? ` ${meta.camera_model}`
        : '';
      cameraStr = `${makeStr}${modelStr}`.trim();
    }
    const fExifCamera = document.getElementById('f-exif-camera');
    const fExifTimestamp = document.getElementById('f-exif-timestamp');
    const fExifSoftware = document.getElementById('f-exif-software');
    const fExifMismatch = document.getElementById('f-exif-time-mismatch');
    const fExifFlag = document.getElementById('f-exif-software-flag');
    const fExifRaw = document.getElementById('f-exif-raw-tags');

    if (fExifCamera) fExifCamera.innerText = cameraStr;
    if (fExifTimestamp) fExifTimestamp.innerText = meta.date_time || 'Not Available';
    if (fExifSoftware) fExifSoftware.innerText = meta.software_name || 'None detected';
    if (fExifMismatch) fExifMismatch.innerText = meta.timestamp_mismatch ? 'Flagged (Discrepancy detected)' : 'Normal';

    if (fExifFlag) {
      if (meta.editing_software_detected) {
        fExifFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/30';
        fExifFlag.innerText = `Editor Detected (${meta.detected_software_category || 'Software'})`;
      } else if (meta.transit_detected) {
        fExifFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-blue-500/20 text-blue-300 border border-blue-500/30';
        fExifFlag.innerText = `${meta.transit_platform || 'Messaging'} Transit`;
      } else if (!meta.has_exif && !meta.has_metadata) {
        fExifFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-slate-800 text-slate-400 border border-slate-700';
        fExifFlag.innerText = 'No EXIF Metadata';
      } else if (!meta.has_exif && meta.has_metadata) {
        fExifFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30';
        fExifFlag.innerText = 'Container Metadata Found';
      } else {
        fExifFlag.className = 'px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30';
        fExifFlag.innerText = 'EXIF Intact (No Editor Flag)';
      }
    }

    const fTransitBanner = document.getElementById('f-exif-transit-banner');
    const fTransitTitle = document.getElementById('f-exif-transit-title');
    const fTransitDesc = document.getElementById('f-exif-transit-desc');
    if (fTransitBanner && fTransitTitle && fTransitDesc) {
      if (meta.transit_detected) {
        fTransitBanner.classList.remove('hidden');
        fTransitTitle.innerText = `Platform Transit Identified: ${meta.transit_platform || 'Messaging / Social Media'}`;
        fTransitDesc.innerText = meta.transit_note || '';
      } else {
        fTransitBanner.classList.add('hidden');
      }
    }

    if (fExifRaw) {
      const rawTags = meta.raw_tags || {};
      fExifRaw.innerText = Object.keys(rawTags).length > 0
        ? JSON.stringify(rawTags, null, 2)
        : 'No embedded EXIF, XMP, or container metadata tags found in this image.';
    }
  }

});
