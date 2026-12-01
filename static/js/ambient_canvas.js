/**
 * TruthLens High-Tech Cyber-Forensic Ambient Canvas Engine
 * Combines 3 interactive visual layers:
 * 1. Volumetric Deep-Space Nebula Glow (Theme-reactive)
 * 2. Animated Neural Constellation Particle Mesh (Cursor-reactive)
 * 3. Flowing 3D Cyber Perspective Grid Wave (Digital Horizon)
 */

(function() {
  let canvas, ctx;
  let width, height;
  let particles = [];
  const isReportsPage = window.location.pathname.includes('/reports');
  let mouse = { x: null, y: null, radius: isReportsPage ? 60 : 85 };
  let animId = null;
  let waveTime = 0;

  const THEME_PALETTES = {
    charcoal: {
      colors: [
        { r: 251, g: 146, b: 60 },  // Orange
        { r: 249, g: 115, b: 22 },  // Deep orange
        { r: 234, g: 88, b: 12 },   // Burnt orange
        { r: 253, g: 186, b: 116 }  // Warm highlight
      ],
      nebula1: 'rgba(249, 115, 22, 0.20)',
      nebula2: 'rgba(234, 88, 12, 0.22)',
      filament: '249, 115, 22',
      horizon: '251, 146, 60'
    },
    violet: {
      colors: [
        { r: 168, g: 85, b: 247 },  // Electric Purple (#a855f7)
        { r: 192, g: 132, b: 252 }, // Radiant Lilac (#c084fc)
        { r: 236, g: 72, b: 153 },  // Neon Fuchsia (#ec4899)
        { r: 217, g: 70, b: 239 }   // Neon Orchid (#d946ef)
      ],
      nebula1: 'rgba(147, 51, 234, 0.14)',
      nebula2: 'rgba(236, 72, 153, 0.11)',
      filament: '168, 85, 247',
      horizon: '192, 132, 252'
    },
    crimson: {
      colors: [
        { r: 244, g: 63, b: 94 },   // Neon Ruby (#f43f5e)
        { r: 251, g: 113, b: 133 }, // Coral Rose (#fb7185)
        { r: 225, g: 29, b: 72 },   // Deep Crimson (#e11d48)
        { r: 245, g: 158, b: 11 }   // Warm Gold Glow (#f59e0b)
      ],
      nebula1: 'rgba(244, 63, 94, 0.14)',
      nebula2: 'rgba(225, 29, 72, 0.10)',
      filament: '244, 63, 94',
      horizon: '251, 113, 133'
    },
    emerald: {
      colors: [
        { r: 16, g: 185, b: 129 },  // Neon Emerald (#10b981)
        { r: 0, g: 245, b: 155 },   // Cyber Mint (#00f59b)
        { r: 132, g: 204, b: 22 },  // Lime (#84cc16)
        { r: 52, g: 211, b: 153 }   // Mint Glow (#34d399)
      ],
      nebula1: 'rgba(16, 185, 129, 0.14)',
      nebula2: 'rgba(0, 245, 155, 0.09)',
      filament: '16, 185, 129',
      horizon: '0, 245, 155'
    },
    amber: {
      colors: [
        { r: 245, g: 158, b: 11 },  // Amber (#f59e0b)
        { r: 249, g: 115, b: 22 },  // Tangerine (#f97316)
        { r: 234, g: 179, b: 8 },   // Gold (#eab308)
        { r: 244, g: 63, b: 94 }    // Rose (#f43f5e)
      ],
      nebula1: 'rgba(245, 158, 11, 0.14)',
      nebula2: 'rgba(234, 88, 12, 0.10)',
      filament: '245, 158, 11',
      horizon: '249, 115, 22'
    }
  };

  let activeTheme = localStorage.getItem('truthlens_theme') || 'charcoal';
  let currentPalette = THEME_PALETTES[activeTheme] || THEME_PALETTES.charcoal;

  class Particle {
    constructor() {
      this.reset(true);
    }

    reset(initial = false) {
      this.x = initial ? Math.random() * width : Math.random() * width;
      this.y = initial ? Math.random() * height : Math.random() * height;
      const speedFactor = isReportsPage ? 0.25 : 0.45;
      this.vx = (Math.random() - 0.5) * speedFactor;
      this.vy = (Math.random() - 0.5) * speedFactor;
      this.radius = Math.random() * 2.0 + 1.0;
      this.baseAlpha = Math.random() * 0.45 + 0.25;
      this.alpha = this.baseAlpha;
      this.pulseSpeed = Math.random() * 0.02 + 0.01;
      this.pulsePhase = Math.random() * Math.PI * 2;
      this.color = currentPalette.colors[Math.floor(Math.random() * currentPalette.colors.length)];
    }

    update() {
      this.pulsePhase += this.pulseSpeed;
      this.alpha = this.baseAlpha + Math.sin(this.pulsePhase) * 0.15;

      this.x += this.vx;
      this.y += this.vy;

      if (this.x < -20) this.x = width + 20;
      else if (this.x > width + 20) this.x = -20;

      if (this.y < -20) this.y = height + 20;
      else if (this.y > height + 20) this.y = -20;

      // Cursor interaction (damped sensitivity)
      if (mouse.x !== null && mouse.y !== null) {
        const dx = mouse.x - this.x;
        const dy = mouse.y - this.y;
        const dist = Math.sqrt(dx * dx + dy * dy);

        if (dist < mouse.radius) {
          const force = (mouse.radius - dist) / mouse.radius;
          const angle = Math.atan2(dy, dx);
          const pushFactor = isReportsPage ? 0.2 : 0.45;
          this.x -= Math.cos(angle) * force * pushFactor;
          this.y -= Math.sin(angle) * force * pushFactor;
        }
      }
    }

    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${this.color.r}, ${this.color.g}, ${this.color.b}, ${this.alpha})`;
      ctx.shadowColor = `rgba(${this.color.r}, ${this.color.g}, ${this.color.b}, 0.9)`;
      ctx.shadowBlur = 10;
      ctx.fill();
      ctx.shadowBlur = 0;
    }
  }

  function init() {
    canvas = document.getElementById('forensic-ambient-canvas');
    if (!canvas) return;
    ctx = canvas.getContext('2d');

    resize();
    window.addEventListener('resize', resize);

    window.addEventListener('mousemove', (e) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    });

    window.addEventListener('mouseleave', () => {
      mouse.x = null;
      mouse.y = null;
    });

    window.addEventListener('themechanged', (e) => {
      activeTheme = e.detail.theme;
      currentPalette = THEME_PALETTES[activeTheme] || THEME_PALETTES.violet;
      particles.forEach(p => {
        p.color = currentPalette.colors[Math.floor(Math.random() * currentPalette.colors.length)];
      });
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        if (animId) cancelAnimationFrame(animId);
      } else {
        loop();
      }
    });

    createParticles();
    loop();
  }

  function resize() {
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = width;
    canvas.height = height;
    createParticles();
  }

  function createParticles() {
    const count = Math.min(160, Math.max(65, Math.floor((width * height) / 13000)));
    particles = [];
    for (let i = 0; i < count; i++) {
      particles.push(new Particle());
    }
  }

  function drawAtmosphericGlow() {
    const t = waveTime * 0.4;
    
    // Top-left nebula
    const g1 = ctx.createRadialGradient(
      width * 0.25 + Math.sin(t * 0.7) * 90,
      height * 0.25 + Math.cos(t * 0.6) * 70,
      30,
      width * 0.25,
      height * 0.25,
      width * 0.55
    );
    g1.addColorStop(0, currentPalette.nebula1);
    g1.addColorStop(1, 'transparent');
    ctx.fillStyle = g1;
    ctx.fillRect(0, 0, width, height);

    // Bottom-right nebula
    const g2 = ctx.createRadialGradient(
      width * 0.75 + Math.cos(t * 0.5) * 110,
      height * 0.75 + Math.sin(t * 0.8) * 90,
      40,
      width * 0.75,
      height * 0.75,
      width * 0.6
    );
    g2.addColorStop(0, currentPalette.nebula2);
    g2.addColorStop(1, 'transparent');
    ctx.fillStyle = g2;
    ctx.fillRect(0, 0, width, height);
  }

  function drawCyberHorizonWave() {
    const horizonY = height * 0.65;
    const waveHeight = height - horizonY;
    if (waveHeight <= 0) return;

    ctx.save();
    const rows = 14;
    const cols = 30;
    const stepX = width / cols;

    for (let r = 0; r < rows; r++) {
      const progress = r / rows;
      const yBase = horizonY + Math.pow(progress, 1.8) * waveHeight;
      const alpha = 0.04 + progress * 0.16;

      ctx.beginPath();
      for (let c = 0; c <= cols; c++) {
        const x = c * stepX;
        const waveOffset = Math.sin(x * 0.005 + waveTime * 1.5 + r * 0.3) * (10 * progress) +
                           Math.cos(x * 0.01 - waveTime * 0.8) * (6 * progress);
        const y = yBase + waveOffset;

        if (c === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = `rgba(${currentPalette.horizon}, ${alpha})`;
      ctx.lineWidth = 1.0;
      ctx.stroke();
    }

    const vanishX = width / 2;
    const pLines = 26;
    for (let i = 0; i <= pLines; i++) {
      const bottomX = (width / pLines) * i;
      ctx.beginPath();
      ctx.moveTo(vanishX + (bottomX - vanishX) * 0.15, horizonY);
      ctx.lineTo(bottomX, height);
      ctx.strokeStyle = `rgba(${currentPalette.horizon}, 0.06)`;
      ctx.lineWidth = 0.8;
      ctx.stroke();
    }

    ctx.restore();
  }

  function drawFilaments() {
    const connectDist = width < 768 ? 100 : 135;

    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);

        if (dist < connectDist) {
          const alpha = (1 - dist / connectDist) * 0.32;
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(${currentPalette.filament}, ${alpha})`;
          ctx.lineWidth = 0.9;
          ctx.stroke();
        }
      }

      // Filaments to mouse (soft & damped)
      if (mouse.x !== null && mouse.y !== null) {
        const dx = particles[i].x - mouse.x;
        const dy = particles[i].y - mouse.y;
        const dist = Math.sqrt(dx * dx + dy * dy);

        if (dist < mouse.radius) {
          const maxAlpha = isReportsPage ? 0.16 : 0.28;
          const alpha = (1 - dist / mouse.radius) * maxAlpha;
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.strokeStyle = `rgba(${currentPalette.filament}, ${alpha})`;
          ctx.lineWidth = isReportsPage ? 0.6 : 0.85;
          ctx.stroke();
        }
      }
    }
  }

  function loop() {
    waveTime += isReportsPage ? 0.005 : 0.008;
    ctx.clearRect(0, 0, width, height);

    drawAtmosphericGlow();
    drawCyberHorizonWave();
    drawFilaments();

    for (let i = 0; i < particles.length; i++) {
      particles[i].update();
      particles[i].draw();
    }

    animId = requestAnimationFrame(loop);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
