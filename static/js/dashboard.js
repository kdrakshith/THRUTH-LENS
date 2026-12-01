// TruthLens Dashboard Logic - Loads real metrics from backend API

document.addEventListener('DOMContentLoaded', () => {
  fetchDashboardMetrics();
});

let verdictChartInstance = null;

async function fetchDashboardMetrics() {
  try {
    const res = await fetch('/api/dashboard/stats');
    const data = await res.json();

    if (!data.success) {
      console.error('Failed to load dashboard metrics:', data.error);
      return;
    }

    const stats = data.stats;
    animateStatCounter('stat-registered', stats.total_registered);
    animateStatCounter('stat-analysed', stats.total_analysed);
    animateStatCounter('stat-manipulated', stats.potentially_manipulated);
    animateStatCounter('stat-verified', stats.successfully_verified);

    // Render Doughnut Chart
    renderVerdictChart(stats);

    // Populate Recent Activities Table
    renderRecentActivities(data.recent_activities);

  } catch (err) {
    console.error('Dashboard network error:', err);
  }
}

function animateStatCounter(elemId, targetVal, duration = 1200) {
  const elem = document.getElementById(elemId);
  if (!elem) return;
  const startVal = 0;
  const startTime = performance.now();
  
  function updateCounter(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1.0);
    // Smooth easeOutExpo
    const ease = progress === 1 ? 1 : 1 - Math.pow(2, -10 * progress);
    const current = Math.floor(ease * targetVal);
    elem.innerText = current.toLocaleString();
    if (progress < 1.0) {
      requestAnimationFrame(updateCounter);
    } else {
      elem.innerText = targetVal.toLocaleString();
    }
  }
  requestAnimationFrame(updateCounter);
}

function renderVerdictChart(stats) {
  const ctx = document.getElementById('verdictChart');
  if (!ctx) return;

  const authentic = stats.successfully_verified;
  const manipulated = stats.potentially_manipulated;
  const other = Math.max(0, stats.total_analysed - (authentic + manipulated));

  if (verdictChartInstance) {
    verdictChartInstance.destroy();
  }

  // If no data yet, show default placeholder
  const hasData = stats.total_analysed > 0;
  const chartData = hasData ? [authentic, manipulated, other] : [1, 0, 0];
  const chartColors = hasData 
    ? ['#10b981', '#f43f5e', '#3b82f6'] 
    : ['#1e293b', '#1e293b', '#1e293b'];

  verdictChartInstance = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: hasData ? ['Authentic / Clean', 'Manipulated / Suspicious', 'Other / Inconclusive'] : ['No records yet'],
      datasets: [{
        data: chartData,
        backgroundColor: chartColors,
        borderWidth: 2,
        borderColor: '#0d1527',
        hoverOffset: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: 'bottom',
          labels: {
            color: '#94a3b8',
            font: { size: 10, family: 'Inter' },
            boxWidth: 10,
            padding: 12
          }
        }
      },
      cutout: '72%'
    }
  });
}

function renderRecentActivities(activities) {
  const tbody = document.getElementById('recent-activities-body');
  if (!tbody) return;

  if (!activities || activities.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8" class="text-center py-8 text-slate-500">
          <p>No recent verification activity found.</p>
          <a href="/verify" class="text-blue-400 hover:underline text-[11px] mt-1 inline-block">Start first verification</a>
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = activities.map(item => {
    let badgeClass = 'badge-info';
    if (item.verdict.includes('AUTHENTIC') || item.verdict.includes('CLEAN')) {
      badgeClass = 'badge-authentic';
    } else if (item.verdict.includes('TAMPERED') || item.verdict.includes('MODIFIED')) {
      badgeClass = 'badge-danger';
    } else if (item.verdict.includes('SUSPICIOUS')) {
      badgeClass = 'badge-warning';
    }

    const scenarioText = item.is_registered_match 
      ? '<span class="px-2 py-0.5 rounded text-[10px] bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-semibold">Scenario A</span>' 
      : '<span class="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700">Scenario B</span>';

    const shaText = item.sha256_match
      ? '<span class="text-emerald-400 font-medium"><i class="fa-solid fa-circle-check text-[10px] mr-1"></i> Match</span>'
      : (item.is_registered_match
        ? '<span class="text-rose-400 font-medium"><i class="fa-solid fa-triangle-exclamation text-[10px] mr-1"></i> Altered</span>'
        : '<span class="text-slate-500">Unregistered</span>');

    const wmText = item.watermark_detected
      ? '<span class="text-indigo-400 font-medium"><i class="fa-solid fa-check"></i> Extracted</span>'
      : '<span class="text-slate-500">None</span>';

    return `
      <tr class="hover:bg-slate-800/30 transition">
        <td class="py-3 px-4 font-mono font-semibold text-cyan-300">
          <a href="/report/${item.analysis_id}" class="hover:underline">${item.analysis_id}</a>
        </td>
        <td class="py-3 px-4 max-w-[160px] truncate" title="${item.query_filename}">
          ${item.query_filename}
        </td>
        <td class="py-3 px-4">${scenarioText}</td>
        <td class="py-3 px-4">${shaText}</td>
        <td class="py-3 px-4">${wmText}</td>
        <td class="py-3 px-4">
          <span class="${badgeClass} px-2.5 py-0.5 rounded-full text-[10px] font-semibold">
            ${item.verdict.replace(/_/g, ' ')}
          </span>
        </td>
        <td class="py-3 px-4 text-slate-400 font-mono text-[11px]">${item.created_at}</td>
        <td class="py-3 px-4 text-right space-x-1.5">
          <a href="/report/${item.analysis_id}" class="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition inline-block" title="View Dossier">
            <i class="fa-solid fa-eye text-xs"></i>
          </a>
          <a href="/api/download/report/${item.analysis_id}" class="p-1.5 rounded bg-blue-600/20 hover:bg-blue-600/40 text-blue-400 border border-blue-500/30 transition inline-block" title="Download PDF">
            <i class="fa-solid fa-download text-xs"></i>
          </a>
        </td>
      </tr>
    `;
  }).join('');
}
