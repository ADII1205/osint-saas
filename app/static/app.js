/* Tracepoint — small, dependency-free UI layer. */
(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  /* ------------------------------------------------------------ toasts */
  const toastRoot = $("#toast-root");
  function toast(message, kind = "info") {
    if (!toastRoot) return;
    const node = document.createElement("div");
    node.className = `toast ${kind}`;
    node.textContent = message;
    toastRoot.appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transition = "opacity .25s";
      setTimeout(() => node.remove(), 300);
    }, 3200);
  }

  /* ------------------------------------------------------------ mobile nav */
  const navToggle = $("#nav-toggle");
  const nav = $("#nav");
  if (navToggle && nav) {
    navToggle.addEventListener("click", () => nav.classList.toggle("open"));
  }

  /* ------------------------------------------------------------ destructive confirmations */
  $$("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm || "Are you sure?")) {
        event.preventDefault();
      }
    });
  });

  /* ------------------------------------------------------------ copy buttons */
  $$("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const target = $(button.dataset.copy);
      if (!target) return;
      const value = target.textContent.trim();
      try {
        await navigator.clipboard.writeText(value);
        toast("Copied to clipboard", "success");
        const original = button.textContent;
        button.textContent = "Copied";
        setTimeout(() => (button.textContent = original), 1400);
      } catch {
        toast("Could not copy — select the text manually.", "error");
      }
    });
  });

  /* ------------------------------------------------------------ live scan */
  const live = $("#scan-live");
  if (!live) return;

  const status = live.dataset.status;
  if (!["queued", "running"].includes(status)) return;

  const scanId = live.dataset.scanId;
  const statusPill = $("#status-pill");
  const stageLabel = $("#live-stage");
  const hint = $("#live-hint");
  const progressBar = $("#live-progress");
  const progressLabel = $("#live-progress-label");
  const findingsLabel = $("#live-findings");
  const gradeLabel = $("#live-grade");
  const riskLabel = $("#live-risk");

  let finished = false;

  function apply(payload) {
    if (!payload) return;
    live.dataset.status = payload.status;
    if (statusPill) {
      statusPill.textContent = payload.status;
      statusPill.className = `pill pill-${payload.status}`;
    }
    if (stageLabel) stageLabel.textContent = payload.stage;
    if (progressBar) progressBar.style.width = `${payload.progress}%`;
    if (progressLabel) progressLabel.textContent = `${payload.progress}%`;
    if (findingsLabel) findingsLabel.textContent = payload.findings;
    if (gradeLabel) gradeLabel.textContent = payload.grade;
    if (riskLabel) riskLabel.textContent = payload.risk_score ?? "—";

    if (hint) {
      if (payload.status === "succeeded") hint.textContent = "Complete";
      else if (payload.status === "failed") hint.textContent = payload.error || "Failed";
      else if (payload.status === "cancelled") hint.textContent = "Cancelled";
      else hint.textContent = "Running scanners…";
    }

    if (["succeeded", "failed", "cancelled"].includes(payload.status) && !finished) {
      finished = true;
      setTimeout(() => window.location.reload(), 800);
    }
  }

  if (window.EventSource) {
    const source = new EventSource(`/api/v1/scans/${scanId}/events`);
    source.addEventListener("progress", (event) => {
      try {
        apply(JSON.parse(event.data));
      } catch {
        /* ignore malformed frame */
      }
    });
    source.addEventListener("done", (event) => {
      try {
        apply(JSON.parse(event.data));
      } catch {
        /* ignore */
      }
      source.close();
    });
    source.onerror = () => {
      source.close();
      poll();
    };
  } else {
    poll();
  }

  function poll() {
    const tick = async () => {
      if (finished) return;
      try {
        const response = await fetch(`/api/v1/scans/${scanId}`, {
          headers: { Accept: "application/json" },
          credentials: "same-origin",
        });
        if (response.ok) apply(await response.json());
      } catch {
        toast("Lost connection to the server.", "error");
      }
    };
    tick();
    setInterval(tick, 1500);
  }
})();
