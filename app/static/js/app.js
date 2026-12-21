/* SentinelKey — Client-side controller
 * Privacy guarantees:
 * - Zero localStorage, sessionStorage, cookies, or IndexedDB usage.
 * - All requests stay strictly on the local Flask origin (/api/analyze, /api/generate).
 * - Uses safe DOM APIs (textContent) exclusively — never innerHTML with user data.
 */

(() => {
  "use strict";

  const DEBOUNCE_MS = 140;

  const CHECK_ORDER = [
    "min_length_8",
    "recommended_length_12",
    "strong_length_16",
    "has_uppercase",
    "has_lowercase",
    "has_numbers",
    "has_symbols",
    "no_repeated_patterns",
    "no_common_patterns",
    "not_common_password",
  ];

  // Analyzer elements
  const passwordInput = document.getElementById("password-input");
  const toggleVisibilityBtn = document.getElementById("toggle-visibility");
  const copyInputBtn = document.getElementById("copy-input");
  const clearInputBtn = document.getElementById("clear-input");
  const iconEye = toggleVisibilityBtn.querySelector(".icon-eye");
  const iconEyeOff = toggleVisibilityBtn.querySelector(".icon-eye-off");

  const ratingBadge = document.getElementById("rating-badge");
  const scoreValue = document.getElementById("score-value");
  const scoreProgress = document.getElementById("score-progress");

  const metricLength = document.getElementById("metric-length");
  const metricUnique = document.getElementById("metric-unique");
  const metricEntropy = document.getElementById("metric-entropy");
  const metricRawEntropy = document.getElementById("metric-raw-entropy");
  const metricCrackTime = document.getElementById("metric-crack-time");
  const metricClasses = document.getElementById("metric-classes");
  const metricCounts = document.getElementById("metric-counts");

  const varietyWarning = document.getElementById("variety-warning");
  const analyzerError = document.getElementById("analyzer-error");

  const checklistSummary = document.getElementById("checklist-summary");
  const checklistItems = new Map();
  document.querySelectorAll("#checklist-list li[data-check]").forEach((li) => {
    checklistItems.set(li.dataset.check, li);
  });

  const patternCount = document.getElementById("pattern-count");
  const patternsContainer = document.getElementById("patterns-container");
  const suggestionsList = document.getElementById("suggestions-list");
  const breakdownContainer = document.getElementById("breakdown-container");

  // Generator elements
  const generatedOutput = document.getElementById("generated-password");
  const toggleGeneratedMaskBtn = document.getElementById("toggle-generated-mask");
  const copyGeneratedBtn = document.getElementById("copy-generated");
  const useGeneratedBtn = document.getElementById("use-generated");
  const generateBtn = document.getElementById("generate-btn");
  const generatorFeedback = document.getElementById("generator-feedback");
  const generatorRating = document.getElementById("generator-rating");
  const generatorMeta = document.getElementById("generator-meta");
  const generatorError = document.getElementById("generator-error");

  const genLengthInput = document.getElementById("gen-length");
  const genLengthValue = document.getElementById("gen-length-value");
  const optUppercase = document.getElementById("opt-uppercase");
  const optLowercase = document.getElementById("opt-lowercase");
  const optNumbers = document.getElementById("opt-numbers");
  const optSymbols = document.getElementById("opt-symbols");
  const optExcludeAmbiguous = document.getElementById("opt-exclude-ambiguous");

  const toastEl = document.getElementById("toast");

  let debounceTimer = null;
  let activeAbortController = null;
  let toastTimer = null;

  function showToast(message) {
    toastEl.textContent = message;
    toastEl.classList.remove("hidden");
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(() => {
      toastEl.classList.add("hidden");
    }, 2200);
  }

  function showError(targetEl, message) {
    if (!message) {
      targetEl.textContent = "";
      targetEl.classList.add("hidden");
      return;
    }
    targetEl.textContent = message;
    targetEl.classList.remove("hidden");
  }

  function resetToIdleView() {
    ratingBadge.textContent = "Idle";
    ratingBadge.dataset.tier = "idle";

    scoreValue.textContent = "0";
    scoreProgress.value = 0;
    scoreProgress.dataset.tier = "idle";

    metricLength.textContent = "0 chars";
    metricUnique.textContent = "0 unique";
    metricEntropy.textContent = "0.0 bits";
    metricRawEntropy.textContent = "Pool: 0.0 bits";
    metricCrackTime.textContent = "—";
    metricClasses.textContent = "0 / 4 classes";
    metricCounts.textContent = "U:0 · L:0 · N:0 · S:0";

    varietyWarning.classList.add("hidden");
    showError(analyzerError, "");

    checklistSummary.textContent = `0 / ${CHECK_ORDER.length} met`;
    CHECK_ORDER.forEach((key) => {
      const li = checklistItems.get(key);
      if (li) li.dataset.state = "idle";
    });

    patternCount.textContent = "0 flags";
    patternsContainer.replaceChildren(
      createParagraph(
        "empty-state",
        "Enter a password above to scan for repeats, sequences, keyboard walks, and common substitutions."
      )
    );

    suggestionsList.replaceChildren(
      createListItem("Enter a password or generate a random one to evaluate its strength."),
      createListItem("Aim for at least 12–16 characters using random characters or a unique multi-word passphrase.")
    );

    breakdownContainer.replaceChildren(
      createParagraph(
        "empty-state",
        "Points awarded and deducted appear here so the calculation stays transparent."
      )
    );
  }

  function createParagraph(className, text) {
    const p = document.createElement("p");
    p.className = className;
    p.textContent = text;
    return p;
  }

  function createListItem(text) {
    const li = document.createElement("li");
    li.textContent = text;
    return li;
  }

  function renderAnalysis(data) {
    if (data.is_empty) {
      resetToIdleView();
      return;
    }

    const tier = data.tier || "very-weak";
    ratingBadge.textContent = data.rating;
    ratingBadge.dataset.tier = tier;

    scoreValue.textContent = String(data.score);
    scoreProgress.value = data.score;
    scoreProgress.dataset.tier = tier;

    metricLength.textContent = `${data.length} ${data.length === 1 ? "char" : "chars"}`;
    metricUnique.textContent = `${data.unique_chars} unique`;
    metricEntropy.textContent = `${Number(data.effective_entropy_bits).toFixed(1)} bits`;
    metricRawEntropy.textContent = `Pool: ${Number(data.raw_entropy_bits).toFixed(1)} bits`;
    metricCrackTime.textContent = data.crack_time && data.crack_time.label ? data.crack_time.label : "—";

    const counts = data.character_counts || {};
    const classCount =
      (counts.uppercase > 0 ? 1 : 0) +
      (counts.lowercase > 0 ? 1 : 0) +
      (counts.numbers > 0 ? 1 : 0) +
      (counts.symbols > 0 ? 1 : 0);
    metricClasses.textContent = `${classCount} / 4 classes`;
    metricCounts.textContent = `U:${counts.uppercase || 0} · L:${counts.lowercase || 0} · N:${counts.numbers || 0} · S:${counts.symbols || 0}`;

    if (data.variety_warning) {
      varietyWarning.classList.remove("hidden");
    } else {
      varietyWarning.classList.add("hidden");
    }

    // Checklist
    let metCount = 0;
    const checks = data.checks || {};
    CHECK_ORDER.forEach((key) => {
      const li = checklistItems.get(key);
      if (!li) return;
      const passed = Boolean(checks[key]);
      if (passed) metCount += 1;
      li.dataset.state = passed ? "pass" : "fail";
    });
    checklistSummary.textContent = `${metCount} / ${CHECK_ORDER.length} met`;

    // Patterns
    const patterns = Array.isArray(data.patterns) ? data.patterns : [];
    patternCount.textContent = `${patterns.length} ${patterns.length === 1 ? "flag" : "flags"}`;
    if (patterns.length === 0) {
      const okBox = document.createElement("div");
      okBox.className = "pattern-ok";
      okBox.textContent = "No common passwords, repeated runs, sequential patterns, or keyboard walks detected.";
      patternsContainer.replaceChildren(okBox);
    } else {
      const fragment = document.createDocumentFragment();
      patterns.forEach((finding) => {
        const item = document.createElement("div");
        item.className = "pattern-item";

        const header = document.createElement("div");
        header.className = "pattern-item-header";

        const typeSpan = document.createElement("span");
        typeSpan.className = "pattern-type";
        typeSpan.textContent = finding.type || "Pattern";

        const sevSpan = document.createElement("span");
        const severity = ["critical", "high", "medium", "low"].includes(finding.severity)
          ? finding.severity
          : "low";
        sevSpan.className = `severity-tag severity-${severity}`;
        sevSpan.textContent = severity;

        header.append(typeSpan, sevSpan);

        const msg = document.createElement("p");
        msg.className = "pattern-msg";
        msg.textContent = finding.message || "";

        item.append(header, msg);
        fragment.appendChild(item);
      });
      patternsContainer.replaceChildren(fragment);
    }

    // Suggestions
    const tips = Array.isArray(data.suggestions) ? data.suggestions : [];
    const tipFragment = document.createDocumentFragment();
    tips.forEach((tip) => tipFragment.appendChild(createListItem(tip)));
    suggestionsList.replaceChildren(tipFragment);

    // Breakdown
    const rows = Array.isArray(data.breakdown) ? data.breakdown : [];
    const breakdownFragment = document.createDocumentFragment();
    rows.forEach((entry) => {
      const row = document.createElement("div");
      row.className = "breakdown-row";

      const info = document.createElement("div");
      info.className = "breakdown-info";

      const label = document.createElement("span");
      label.className = "breakdown-label";
      label.textContent = entry.label || entry.category || "Factor";

      const detail = document.createElement("span");
      detail.className = "breakdown-detail";
      detail.textContent = entry.detail || "";

      info.append(label, detail);

      const deltaVal = Number(entry.delta) || 0;
      const deltaSpan = document.createElement("span");
      deltaSpan.className =
        deltaVal > 0
          ? "breakdown-delta delta-pos"
          : deltaVal < 0
            ? "breakdown-delta delta-neg"
            : "breakdown-delta delta-zero";
      deltaSpan.textContent = deltaVal > 0 ? `+${deltaVal}` : `${deltaVal}`;

      row.append(info, deltaSpan);
      breakdownFragment.appendChild(row);
    });
    breakdownContainer.replaceChildren(breakdownFragment);
  }

  function updateInputActionButtons() {
    const hasValue = passwordInput.value.length > 0;
    copyInputBtn.disabled = !hasValue;
    clearInputBtn.disabled = !hasValue;
  }

  async function requestAnalysis(password) {
    if (activeAbortController) {
      activeAbortController.abort();
    }

    if (password.length === 0) {
      resetToIdleView();
      return;
    }

    activeAbortController = new AbortController();
    showError(analyzerError, "");

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
        cache: "no-store",
        signal: activeAbortController.signal,
      });

      const contentType = response.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        showError(analyzerError, "Unexpected response format from the local analysis endpoint.");
        return;
      }

      const payload = await response.json();
      if (!response.ok) {
        showError(analyzerError, payload.error || "Unable to analyze password.");
        return;
      }

      renderAnalysis(payload);
    } catch (error) {
      if (error && error.name === "AbortError") {
        return;
      }
      showError(analyzerError, "Could not reach the local analysis endpoint. Ensure the Flask server is running.");
    }
  }

  function scheduleAnalysis() {
    updateInputActionButtons();
    if (debounceTimer) {
      window.clearTimeout(debounceTimer);
    }
    const currentValue = passwordInput.value;
    if (currentValue.length === 0) {
      if (activeAbortController) {
        activeAbortController.abort();
      }
      resetToIdleView();
      return;
    }
    debounceTimer = window.setTimeout(() => {
      requestAnalysis(currentValue);
    }, DEBOUNCE_MS);
  }

  async function copyText(text, successMessage) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const temp = document.createElement("textarea");
        temp.value = text;
        temp.setAttribute("readonly", "true");
        temp.style.position = "fixed";
        temp.style.opacity = "0";
        document.body.appendChild(temp);
        temp.select();
        document.execCommand("copy");
        document.body.removeChild(temp);
      }
      showToast(successMessage);
    } catch {
      showToast("Clipboard copy failed. Please copy manually.");
    }
  }

  async function generatePassword() {
    showError(generatorError, "");
    const payload = {
      length: Number.parseInt(genLengthInput.value, 10),
      uppercase: optUppercase.checked,
      lowercase: optLowercase.checked,
      numbers: optNumbers.checked,
      symbols: optSymbols.checked,
      exclude_ambiguous: optExcludeAmbiguous.checked,
    };

    if (!payload.uppercase && !payload.lowercase && !payload.numbers && !payload.symbols) {
      showError(generatorError, "Select at least one character type to generate a password.");
      return;
    }

    generateBtn.disabled = true;
    const originalLabel = generateBtn.textContent;
    generateBtn.textContent = "Generating...";

    try {
      const response = await fetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        cache: "no-store",
      });

      const contentType = response.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        showError(generatorError, "Unexpected response format from the local generator endpoint.");
        return;
      }

      const data = await response.json();
      if (!response.ok) {
        showError(generatorError, data.error || "Unable to generate password.");
        return;
      }

      generatedOutput.value = data.password;
      copyGeneratedBtn.disabled = false;
      useGeneratedBtn.disabled = false;

      if (data.analysis) {
        generatorRating.textContent = `${data.analysis.rating} (${data.analysis.score}/100)`;
        generatorRating.dataset.tier = data.analysis.tier || "strong";
        generatorMeta.textContent = `${data.length} chars · ~${Number(data.analysis.effective_entropy_bits).toFixed(1)} bits effective entropy · Est. ${data.analysis.crack_time.label}`;
        generatorFeedback.classList.remove("hidden");
      }
    } catch {
      showError(generatorError, "Could not reach the local generator endpoint. Ensure the Flask server is running.");
    } finally {
      generateBtn.disabled = false;
      generateBtn.textContent = originalLabel;
    }
  }

  // Event listeners
  passwordInput.addEventListener("input", scheduleAnalysis);

  passwordInput.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && passwordInput.value.length > 0) {
      passwordInput.value = "";
      scheduleAnalysis();
    }
  });

  toggleVisibilityBtn.addEventListener("click", () => {
    const isHidden = passwordInput.type === "password";
    passwordInput.type = isHidden ? "text" : "password";
    toggleVisibilityBtn.setAttribute("aria-pressed", String(isHidden));
    toggleVisibilityBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
    iconEye.classList.toggle("hidden", isHidden);
    iconEyeOff.classList.toggle("hidden", !isHidden);
    passwordInput.focus();
  });

  copyInputBtn.addEventListener("click", () => {
    copyText(passwordInput.value, "Password copied to clipboard.");
  });

  clearInputBtn.addEventListener("click", () => {
    passwordInput.value = "";
    scheduleAnalysis();
    passwordInput.focus();
  });

  genLengthInput.addEventListener("input", () => {
    genLengthValue.textContent = genLengthInput.value;
  });

  generateBtn.addEventListener("click", generatePassword);

  toggleGeneratedMaskBtn.addEventListener("click", () => {
    const isMasked = generatedOutput.type === "password";
    generatedOutput.type = isMasked ? "text" : "password";
    toggleGeneratedMaskBtn.textContent = isMasked ? "Mask" : "Reveal";
    toggleGeneratedMaskBtn.setAttribute("aria-pressed", String(!isMasked));
  });

  copyGeneratedBtn.addEventListener("click", () => {
    copyText(generatedOutput.value, "Generated password copied to clipboard.");
  });

  useGeneratedBtn.addEventListener("click", () => {
    if (!generatedOutput.value) return;
    if (debounceTimer) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    passwordInput.value = generatedOutput.value;
    updateInputActionButtons();
    requestAnalysis(passwordInput.value);
    passwordInput.scrollIntoView({ behavior: "smooth", block: "center" });
    showToast("Loaded generated password into analyzer.");
  });

  // Initialize clean checklist count & generate an initial sample? Wait:
  // Better NOT to prefill a password into the analyzer so users see the clean idle state immediately,
  // and let them click "Generate Password" explicitly.
  checklistSummary.textContent = `0 / ${CHECK_ORDER.length} met`;
})();
