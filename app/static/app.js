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

  /* ------------------------------------------------------------ lookup kind */
  const kindSwitch = $("#kind-switch");
  if (kindSwitch) {
    const targetInput = $("#target-input");
    const targetHint = $("#target-hint");
    const domainOptions = $("#domain-options");
    const identityNote = $("#identity-note");
    const kindButtons = $$(".kind-btn", kindSwitch);
    const exampleButtons = $$("[data-example]");
    const samples = {};
    exampleButtons.forEach((button) => {
      samples[button.dataset.kind] = button.dataset.example;
    });

    const kinds = {
      domain: {
        placeholder: "example.com",
        hint: "A domain you own or are authorised to test. Scheme is not needed.",
        domainOptions: true,
      },
      ip: {
        placeholder: "93.184.216.34",
        hint: "A public IPv4 or IPv6 address. Private and reserved ranges are rejected.",
        domainOptions: true,
      },
      email: {
        placeholder: "you@example.com",
        hint: "An email address. Checks MX, SPF/DMARC, role and disposable domains, and Gravatar.",
        domainOptions: false,
      },
      username: {
        placeholder: "@torvalds",
        hint: "A social handle starting with @. Checks 1,019 public sites in about a minute.",
        domainOptions: false,
      },
    };

    function setKind(kind, { fill = false } = {}) {
      const config = kinds[kind];
      if (!config) return;
      kindButtons.forEach((button) => {
        const active = button.dataset.kind === kind;
        button.classList.toggle("is-active", active);
        button.setAttribute("aria-pressed", active ? "true" : "false");
      });
      targetInput.placeholder = config.placeholder;
      if (targetHint) targetHint.textContent = config.hint;
      if (domainOptions) {
        domainOptions.hidden = !config.domainOptions;
        $$("input", domainOptions).forEach((box) => {
          box.disabled = !config.domainOptions;
        });
      }
      if (identityNote) identityNote.hidden = config.domainOptions;

      if (fill) {
        const current = targetInput.value.trim().toLowerCase();
        const isOtherSample = Object.entries(samples).some(
          ([sampleKind, sample]) =>
            sampleKind !== kind && sample.toLowerCase() === current
        );
        if (!current || isOtherSample) {
          targetInput.value = kind === "username" ? "@" : samples[kind] || "";
        }
      }
    }

    kindButtons.forEach((button) => {
      button.addEventListener("click", () => {
        setKind(button.dataset.kind, { fill: true });
        targetInput.focus();
      });
    });

    exampleButtons.forEach((button) => {
      button.addEventListener("click", () => {
        setKind(button.dataset.kind);
        targetInput.value = button.dataset.example;
        targetInput.focus();
      });
    });

    setKind("domain");
  }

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
