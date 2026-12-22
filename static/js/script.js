/**
 * CyberShield AI — Frontend Interactions & Chart.js Visualizations
 */

document.addEventListener("DOMContentLoaded", () => {
  initMobileNav();
  initUploadDropzone();
  initTableFilters();
  initDashboardCharts();
  initPerformanceChart();
});

/* -------------------------------------------------------------------------
 * 1. Mobile Navigation Toggle
 * ------------------------------------------------------------------------- */
function initMobileNav() {
  const toggle = document.getElementById("nav-toggle");
  const nav = document.getElementById("nav-links");
  if (!toggle || !nav) return;

  toggle.addEventListener("click", () => {
    const isOpen = nav.classList.toggle("open");
    toggle.setAttribute("aria-expanded", String(isOpen));
  });
}

/* -------------------------------------------------------------------------
 * 2. CSV File Upload Dropzone & Filename Display
 * ------------------------------------------------------------------------- */
function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function initUploadDropzone() {
  const input = document.getElementById("traffic_file");
  const dropzone = document.getElementById("dropzone");
  const selectedBox = document.getElementById("selected-file");
  const filenameEl = document.getElementById("selected-filename");
  const filesizeEl = document.getElementById("selected-filesize");
  const form = document.getElementById("upload-form");
  const analyzeBtn = document.getElementById("analyze-btn");

  if (!input || !dropzone) return;

  function updateFileInfo(file) {
    if (!file) {
      if (selectedBox) selectedBox.hidden = true;
      return;
    }
    if (filenameEl) filenameEl.textContent = file.name;
    if (filesizeEl) filesizeEl.textContent = `(${formatFileSize(file.size)})`;
    if (selectedBox) selectedBox.hidden = false;
  }

  input.addEventListener("change", () => {
    const file = input.files && input.files[0];
    updateFileInfo(file);
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (event) => {
      event.preventDefault();
      dropzone.classList.add("drag-active");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (event) => {
      event.preventDefault();
      dropzone.classList.remove("drag-active");
    });
  });

  dropzone.addEventListener("drop", (event) => {
    const files = event.dataTransfer && event.dataTransfer.files;
    if (!files || files.length === 0) return;

    const dt = new DataTransfer();
    dt.items.add(files[0]);
    input.files = dt.files;
    updateFileInfo(files[0]);
  });

  if (form && analyzeBtn) {
    form.addEventListener("submit", () => {
      if (input.files && input.files.length > 0) {
        analyzeBtn.disabled = true;
        analyzeBtn.textContent = "Analyzing...";
      }
    });
  }
}

/* -------------------------------------------------------------------------
 * 3. Results Table Filtering (All / Normal / Malicious)
 * ------------------------------------------------------------------------- */
function initTableFilters() {
  const buttons = document.querySelectorAll(".filter-btn");
  const table = document.getElementById("results-table");
  const emptyMsg = document.getElementById("table-empty-filter");
  if (!buttons.length || !table) return;

  const rows = Array.from(table.querySelectorAll("tbody tr"));

  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const filter = btn.dataset.filter;
      buttons.forEach((b) => b.classList.toggle("active", b === btn));

      let visibleCount = 0;
      rows.forEach((row) => {
        const match = filter === "all" || row.dataset.status === filter;
        row.hidden = !match;
        if (match) visibleCount += 1;
      });

      if (emptyMsg) {
        emptyMsg.hidden = visibleCount > 0;
      }
    });
  });
}

/* -------------------------------------------------------------------------
 * 4. Shared Chart.js Theme Helpers
 * ------------------------------------------------------------------------- */
function applyChartDefaults() {
  if (typeof Chart === "undefined") return;
  Chart.defaults.color = "#9fb0c6";
  Chart.defaults.font.family = '"Inter", -apple-system, BlinkMacSystemFont, sans-serif';
  Chart.defaults.font.size = 12;
  Chart.defaults.borderColor = "rgba(148, 163, 184, 0.12)";
}

/* -------------------------------------------------------------------------
 * 5. Dashboard Charts (Traffic Pie Chart + Attack Statistics Bar Chart)
 * ------------------------------------------------------------------------- */
function initDashboardCharts() {
  const dataEl = document.getElementById("dashboard-data");
  if (!dataEl || typeof Chart === "undefined") return;

  applyChartDefaults();
  const payload = JSON.parse(dataEl.textContent);

  // Pie / Doughnut chart: Normal vs Malicious
  const pieCanvas = document.getElementById("trafficPieChart");
  if (pieCanvas) {
    new Chart(pieCanvas, {
      type: "doughnut",
      data: {
        labels: ["Normal Traffic", "Malicious Traffic"],
        datasets: [
          {
            data: [payload.normalCount, payload.maliciousCount],
            backgroundColor: ["#2dd4bf", "#f87171"],
            borderColor: "#0e1d33",
            borderWidth: 3,
            hoverOffset: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "60%",
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              padding: 18,
              usePointStyle: true,
              pointStyle: "circle",
            },
          },
          tooltip: {
            backgroundColor: "#081426",
            borderColor: "rgba(148, 163, 184, 0.25)",
            borderWidth: 1,
            padding: 10,
            callbacks: {
              label: (ctx) => {
                const total = payload.normalCount + payload.maliciousCount;
                const value = ctx.raw || 0;
                const pct = total > 0 ? ((value / total) * 100).toFixed(1) : "0.0";
                return ` ${ctx.label}: ${value.toLocaleString()} (${pct}%)`;
              },
            },
          },
        },
      },
    });
  }

  // Bar chart: Attack Statistics
  const barCanvas = document.getElementById("attackBarChart");
  if (barCanvas && payload.attackBreakdown) {
    const labels = Object.keys(payload.attackBreakdown);
    const values = Object.values(payload.attackBreakdown);

    new Chart(barCanvas, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Detected Records",
            data: values,
            backgroundColor: "rgba(34, 211, 238, 0.72)",
            hoverBackgroundColor: "#22d3ee",
            borderRadius: 6,
            maxBarThickness: 48,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "#081426",
            borderColor: "rgba(148, 163, 184, 0.25)",
            borderWidth: 1,
            padding: 10,
            callbacks: {
              label: (ctx) => ` ${ctx.raw.toLocaleString()} records`,
            },
          },
        },
        scales: {
          x: {
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { precision: 0 },
          },
        },
      },
    });
  }
}

/* -------------------------------------------------------------------------
 * 6. Model Performance Comparison Chart
 * ------------------------------------------------------------------------- */
function initPerformanceChart() {
  const dataEl = document.getElementById("performance-data");
  const canvas = document.getElementById("performanceBarChart");
  if (!dataEl || !canvas || typeof Chart === "undefined") return;

  applyChartDefaults();
  const payload = JSON.parse(dataEl.textContent);

  // Subtle inline value labels drawn above each bar
  const valueLabelPlugin = {
    id: "valueLabels",
    afterDatasetsDraw(chart) {
      const { ctx } = chart;
      ctx.save();
      ctx.font = '600 13px "JetBrains Mono", monospace';
      ctx.fillStyle = "#e8eef6";
      ctx.textAlign = "center";
      ctx.textBaseline = "bottom";

      chart.getDatasetMeta(0).data.forEach((bar, idx) => {
        const value = chart.data.datasets[0].data[idx];
        ctx.fillText(`${value.toFixed(2)}%`, bar.x, bar.y - 8);
      });
      ctx.restore();
    },
  };

  new Chart(canvas, {
    type: "bar",
    data: {
      labels: payload.labels,
      datasets: [
        {
          label: "Accuracy (%)",
          data: payload.accuracies,
          backgroundColor: ["rgba(34, 211, 238, 0.85)", "rgba(100, 116, 139, 0.65)"],
          hoverBackgroundColor: ["#22d3ee", "#94a3b8"],
          borderRadius: 8,
          maxBarThickness: 92,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: "#081426",
          borderColor: "rgba(148, 163, 184, 0.25)",
          borderWidth: 1,
          padding: 10,
          callbacks: {
            label: (ctx) => ` Accuracy: ${Number(ctx.raw).toFixed(2)}%`,
          },
        },
      },
      scales: {
        x: {
          grid: { display: false },
        },
        y: {
          beginAtZero: true,
          max: 105,
          ticks: {
            stepSize: 20,
            callback: (val) => (val <= 100 ? `${val}%` : ""),
          },
        },
      },
    },
    plugins: [valueLabelPlugin],
  });
}
