/**
 * TruthLens Interactive Gestures & Cyber Motion System
 * Adds tactile 3D card tilt, forensic reticle pixel loupe,
 * interactive comparison split-slider, and clipboard gestures.
 */

document.addEventListener('DOMContentLoaded', () => {
  initThemeSwitcher();
  initCard3DTilt();
  initForensicLoupe();
  initClickToCopy();
  initComparisonSplitSlider();
  initForensicZoomModal();
});

// =========================================================================
// 1. Interactive 3D Card Tilt Gesture (Damped & Stabilized)
// =========================================================================
function initCard3DTilt() {
  const cards = document.querySelectorAll('.glass-panel, .glass-panel-interactive');
  
  cards.forEach(card => {
    // Exempt tables, report containers, inputs, or wide panels from tilting
    if (
      card.classList.contains('no-tilt') ||
      card.querySelector('table') ||
      card.querySelector('#reports-table-body') ||
      card.querySelector('input') ||
      card.querySelector('select') ||
      card.offsetWidth > 520 ||
      window.location.pathname.includes('/reports')
    ) {
      return;
    }
    
    // For compact cards, apply a very subtle, gentle tilt (max 0.7 deg)
    card.addEventListener('mousemove', (e) => {
      const rect = card.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      
      const centerX = rect.width / 2;
      const centerY = rect.height / 2;
      
      const rotateX = ((y - centerY) / centerY) * -0.7; // Reduced from -3.5 to -0.7 deg
      const rotateY = ((x - centerX) / centerX) * 0.7;  // Reduced from 3.5 to 0.7 deg
      
      card.style.transform = `perspective(1000px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) translateY(-1px)`;
    });
    
    card.addEventListener('mouseleave', () => {
      card.style.transform = 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)';
      card.style.transition = 'transform 0.4s ease';
    });

    card.addEventListener('mouseenter', () => {
      card.style.transition = 'none';
    });
  });
}

// =========================================================================
// 2. Interactive Forensic Reticle Pixel Loupe (2.5x Zoom Magnifier)
// =========================================================================
function initForensicLoupe() {
  // Create or retrieve global loupe element
  let loupe = document.getElementById('forensic-loupe-reticle');
  if (!loupe) {
    loupe = document.createElement('div');
    loupe.id = 'forensic-loupe-reticle';
    loupe.className = 'forensic-loupe';
    loupe.innerHTML = '<span class="loupe-hud-badge">HUD 2.5x</span>';
    document.body.appendChild(loupe);
  }

  const zoomFactor = 2.5;

  // Delegate mouse events across inspectable containers
  document.addEventListener('mousemove', (e) => {
    const targetImg = e.target.closest('.forensic-inspectable, #comp-orig-img, #comp-query-img, #comp-diff-img, #ela-visual-img, #noise-visual-img, #copymove-visual-img, #ai-visual-img, #f-ela-img, #f-noise-img, #f-copymove-img, #f-ai-img');
    
    if (!targetImg || !targetImg.src || targetImg.naturalWidth === 0) {
      loupe.style.display = 'none';
      return;
    }

    const rect = targetImg.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    // Check if cursor is strictly inside image boundaries
    if (x < 0 || y < 0 || x > rect.width || y > rect.height) {
      loupe.style.display = 'none';
      return;
    }

    loupe.style.display = 'block';
    const loupeWidth = 140;
    const loupeHeight = 140;

    // Position loupe centered at cursor
    loupe.style.left = `${e.pageX - loupeWidth / 2}px`;
    loupe.style.top = `${e.pageY - loupeHeight / 2}px`;

    // Set background image and calculate zoomed focal position
    loupe.style.backgroundImage = `url('${targetImg.src}')`;
    loupe.style.backgroundSize = `${rect.width * zoomFactor}px ${rect.height * zoomFactor}px`;

    const bgX = (x * zoomFactor) - (loupeWidth / 2);
    const bgY = (y * zoomFactor) - (loupeHeight / 2);
    loupe.style.backgroundPosition = `-${bgX}px -${bgY}px`;

    // Update coordinates badge
    const badge = loupe.querySelector('.loupe-hud-badge');
    if (badge) {
      const origX = Math.round((x / rect.width) * targetImg.naturalWidth);
      const origY = Math.round((y / rect.height) * targetImg.naturalHeight);
      badge.innerText = `X:${origX} Y:${origY} | 2.5x`;
    }
  });

  document.addEventListener('mouseleave', () => {
    loupe.style.display = 'none';
  });
}

// =========================================================================
// 3. Interactive Drag-to-Compare Split-Screen Reveal Slider Gesture
// =========================================================================
function initComparisonSplitSlider() {
  const container = document.getElementById('split-slider-wrapper');
  if (!container) return;

  const overlay = container.querySelector('.split-slider-overlay');
  const handle = container.querySelector('.split-slider-handle');
  if (!overlay || !handle) return;

  let isDragging = false;

  function updateSliderPosition(clientX) {
    const rect = container.getBoundingClientRect();
    let posX = clientX - rect.left;
    posX = Math.max(0, Math.min(posX, rect.width));
    
    const pct = (posX / rect.width) * 100;
    overlay.style.width = `${pct}%`;
    handle.style.left = `${pct}%`;
  }

  container.addEventListener('mousedown', (e) => {
    isDragging = true;
    updateSliderPosition(e.clientX);
  });

  window.addEventListener('mouseup', () => {
    isDragging = false;
  });

  window.addEventListener('mousemove', (e) => {
    if (!isDragging) return;
    updateSliderPosition(e.clientX);
  });

  // Touch device support
  container.addEventListener('touchstart', (e) => {
    isDragging = true;
    if (e.touches.length > 0) updateSliderPosition(e.touches[0].clientX);
  });

  window.addEventListener('touchend', () => {
    isDragging = false;
  });

  window.addEventListener('touchmove', (e) => {
    if (!isDragging) return;
    if (e.touches.length > 0) updateSliderPosition(e.touches[0].clientX);
  });
}

// =========================================================================
// 4. Click-to-Copy Feedback Toast Gesture
// =========================================================================
function initClickToCopy() {
  // Delegate click for any element with .copyable or containing sha-256 / IDs
  document.addEventListener('click', (e) => {
    const copyTarget = e.target.closest('.copyable, [data-copy]');
    if (!copyTarget) return;

    const textToCopy = copyTarget.getAttribute('data-copy') || copyTarget.innerText.trim();
    if (!textToCopy) return;

    navigator.clipboard.writeText(textToCopy).then(() => {
      showCopyToast(textToCopy);
      
      // Visual pulse on the clicked element
      copyTarget.classList.add('glow-cyan');
      setTimeout(() => copyTarget.classList.remove('glow-cyan'), 600);
    }).catch(err => {
      console.warn('Clipboard write failed:', err);
    });
  });
}

function showCopyToast(copiedText) {
  let toast = document.getElementById('forensic-copy-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'forensic-copy-toast';
    toast.className = 'copy-toast';
    document.body.appendChild(toast);
  }

  const shortText = copiedText.length > 28 ? copiedText.substring(0, 24) + '...' : copiedText;
  toast.innerHTML = `
    <i class="fa-solid fa-circle-check text-cyan-400 text-base"></i>
    <div>
      <div class="font-bold text-white text-xs">Copied to Forensic Clipboard</div>
      <div class="font-mono text-[11px] text-slate-400">${shortText}</div>
    </div>
  `;

  toast.classList.add('show');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => {
    toast.classList.remove('show');
  }, 2200);
}

// =========================================================================
// 5. Fullscreen Forensic Interactive Zoom & Pan Lightbox Modal
// =========================================================================
function initForensicZoomModal() {
  // Inject modal into document body if not present
  let modal = document.getElementById('forensic-zoom-modal');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'forensic-zoom-modal';
    modal.className = 'forensic-modal-backdrop';
    modal.innerHTML = `
      <!-- Top HUD Header -->
      <div class="h-14 px-6 flex items-center justify-between border-b border-slate-800 bg-[#0d1527]/95 z-30">
        <div class="flex items-center space-x-3">
          <div class="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <i class="fa-solid fa-microscope text-sm"></i>
          </div>
          <div>
            <span id="modal-img-title" class="text-sm font-bold text-white tracking-wide">Forensic Micro-Inspection</span>
            <span id="modal-zoom-badge" class="ml-2 px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">100%</span>
          </div>
        </div>
        
        <!-- Controls -->
        <div class="flex items-center space-x-2 text-xs">
          <button type="button" id="modal-btn-out" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition" title="Zoom Out (Mouse Wheel Down)">
            <i class="fa-solid fa-magnifying-glass-minus mr-1"></i> Zoom Out
          </button>
          <button type="button" id="modal-btn-reset" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition" title="Reset Zoom">
            <i class="fa-solid fa-arrows-rotate mr-1"></i> Reset (100%)
          </button>
          <button type="button" id="modal-btn-in" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition" title="Zoom In (Mouse Wheel Up)">
            <i class="fa-solid fa-magnifying-glass-plus mr-1"></i> Zoom In
          </button>
          <button type="button" id="modal-btn-close" class="ml-3 px-3.5 py-1.5 rounded-lg bg-rose-600/20 hover:bg-rose-600 text-rose-300 hover:text-white border border-rose-500/40 transition flex items-center space-x-1.5">
            <i class="fa-solid fa-xmark text-sm"></i>
            <span>Close (Esc)</span>
          </button>
        </div>
      </div>

      <!-- Viewport Canvas -->
      <div id="modal-viewport" class="forensic-modal-viewport">
        <img id="modal-img" src="" alt="Forensic Inspection" class="forensic-modal-img">
      </div>

      <!-- Bottom HUD Status Bar -->
      <div class="h-8 px-6 flex items-center justify-between text-[11px] text-slate-400 bg-[#070b14]/95 border-t border-slate-800/80 z-30 font-mono">
        <div class="flex items-center space-x-3">
          <span><i class="fa-solid fa-computer-mouse text-cyan-400 mr-1"></i><b>Scroll Wheel:</b> Zoom In/Out (50% - 800%)</span>
          <span>&bull;</span>
          <span><b>Click & Drag:</b> Pan Image</span>
          <span>&bull;</span>
          <span><b>Double-Click:</b> Reset</span>
        </div>
        <span id="modal-hud-coords" class="text-cyan-400 font-bold">X: 0 &bull; Y: 0</span>
      </div>
    `;
    document.body.appendChild(modal);
  }

  const modalImg = document.getElementById('modal-img');
  const viewport = document.getElementById('modal-viewport');
  const zoomBadge = document.getElementById('modal-zoom-badge');
  const titleElem = document.getElementById('modal-img-title');
  const coordsElem = document.getElementById('modal-hud-coords');

  let currentScale = 1.0;
  let currentPanX = 0;
  let currentPanY = 0;
  let isPanning = false;
  let startX = 0;
  let startY = 0;

  function applyTransform() {
    modalImg.style.transform = `translate(${currentPanX}px, ${currentPanY}px) scale(${currentScale})`;
    zoomBadge.innerText = `${Math.round(currentScale * 100)}%`;
  }

  function resetZoom() {
    currentScale = 1.0;
    currentPanX = 0;
    currentPanY = 0;
    applyTransform();
  }

  function openModal(imgSrc, title = 'Forensic Inspection') {
    modalImg.src = imgSrc;
    titleElem.innerText = title;
    resetZoom();
    modal.classList.add('active');
    document.body.style.overflow = 'hidden';
  }

  function closeModal() {
    modal.classList.remove('active');
    document.body.style.overflow = '';
    const loupe = document.getElementById('forensic-loupe-reticle');
    if (loupe) loupe.style.display = 'none';
  }

  // Click handler for any inspectable image in the application
  document.addEventListener('click', (e) => {
    const targetImg = e.target.closest('.forensic-inspectable, img[id^="comp-"], img[id^="f-"], img[id^="ela-"], img[id^="noise-"], img[id^="copymove-"], img[id^="ai-"], #result-orig-img, #result-wm-img');
    if (!targetImg || !targetImg.src || targetImg.naturalWidth === 0) return;

    // Determine descriptive title from alt or parent headings
    let imgTitle = targetImg.alt || 'Forensic Examination';
    const parentCard = targetImg.closest('.glass-panel, .space-y-1\\.5, .forensic-tab-pane');
    if (parentCard) {
      const heading = parentCard.querySelector('h3, span.font-medium, span.font-bold, b');
      if (heading) imgTitle = heading.innerText.trim();
    }

    openModal(targetImg.src, imgTitle);
  });

  // Modal Control Buttons
  document.getElementById('modal-btn-in').addEventListener('click', () => {
    currentScale = Math.min(8.0, currentScale * 1.3);
    applyTransform();
  });

  document.getElementById('modal-btn-out').addEventListener('click', () => {
    currentScale = Math.max(0.4, currentScale / 1.3);
    applyTransform();
  });

  document.getElementById('modal-btn-reset').addEventListener('click', resetZoom);
  document.getElementById('modal-btn-close').addEventListener('click', closeModal);

  // Close on Escape key
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && modal.classList.contains('active')) {
      closeModal();
    }
  });

  // Close when clicking directly on backdrop
  viewport.addEventListener('click', (e) => {
    if (e.target === viewport) closeModal();
  });

  // Double click resets zoom
  viewport.addEventListener('dblclick', (e) => {
    e.preventDefault();
    if (currentScale > 1.05 || currentScale < 0.95) {
      resetZoom();
    } else {
      currentScale = 2.5;
      applyTransform();
    }
  });

  // Mouse wheel zoom
  viewport.addEventListener('wheel', (e) => {
    e.preventDefault();
    const zoomIntensity = 0.15;
    if (e.deltaY < 0) {
      // Zoom in
      currentScale = Math.min(8.0, currentScale * (1 + zoomIntensity));
    } else {
      // Zoom out
      currentScale = Math.max(0.4, currentScale * (1 - zoomIntensity));
    }
    applyTransform();
  }, { passive: false });

  // Pan dragging
  viewport.addEventListener('mousedown', (e) => {
    if (e.button !== 0) return;
    isPanning = true;
    startX = e.clientX - currentPanX;
    startY = e.clientY - currentPanY;
    viewport.classList.add('panning');
  });

  window.addEventListener('mousemove', (e) => {
    if (!modal.classList.contains('active')) return;

    // Track coordinates
    if (coordsElem && modalImg.naturalWidth > 0) {
      const rect = modalImg.getBoundingClientRect();
      const x = Math.round(((e.clientX - rect.left) / rect.width) * modalImg.naturalWidth);
      const y = Math.round(((e.clientY - rect.top) / rect.height) * modalImg.naturalHeight);
      if (x >= 0 && y >= 0 && x <= modalImg.naturalWidth && y <= modalImg.naturalHeight) {
        coordsElem.innerText = `X: ${x} • Y: ${y}`;
      }
    }

    if (!isPanning) return;
    currentPanX = e.clientX - startX;
    currentPanY = e.clientY - startY;
    applyTransform();
  });

  window.addEventListener('mouseup', () => {
    isPanning = false;
    viewport.classList.remove('panning');
  });
}

// =========================================================================
// 8. White & Royal Blue Theme Initializer
// =========================================================================
function initThemeSwitcher() {
  const oldThemes = ['violet', 'crimson', 'emerald', 'amber', 'royalblue'];
  oldThemes.forEach(t => {
    document.body.classList.remove(`theme-${t}`);
    document.documentElement.classList.remove(`theme-${t}`);
  });

  document.body.classList.add('theme-charcoal');
  document.documentElement.classList.add('theme-charcoal');
  localStorage.setItem('truthlens_theme', 'charcoal');

  window.dispatchEvent(new CustomEvent('themechanged', { detail: { theme: 'charcoal' } }));
}

