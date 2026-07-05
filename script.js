/* =========================================================
   SECURE PASSWORD GENERATOR — script.js
   Pure Vanilla JavaScript. No frameworks, no backend, no APIs.
   ========================================================= */

/* ---------------------------------------------------------
   1. CONSTANTS & CHARACTER SETS
--------------------------------------------------------- */
const CHAR_SETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  numbers: "0123456789",
  symbols: "!@#$%^&*",
};

// A short list of well-known weak / common passwords used for real analysis.
const COMMON_PASSWORDS = [
  "123456", "password", "123456789", "12345678", "12345", "1234567",
  "qwerty", "abc123", "111111", "123123", "admin", "welcome",
  "letmein", "monkey", "login", "princess", "qwertyuiop", "solo",
  "passw0rd", "starwars", "iloveyou", "master", "sunshine", "football",
  "dragon", "shadow", "trustno1", "121212", "000000", "1q2w3e4r",
  "qazwsx", "password1", "test123", "changeme", "hello", "freedom",
  "whatever", "welcome1", "admin123",
];

const MAX_HISTORY = 5;
const HISTORY_KEY = "securePassGenerator_history";

/* ---------------------------------------------------------
   2. DOM ELEMENT REFERENCES
--------------------------------------------------------- */
const el = {
  // Generator
  passwordOutput: document.getElementById("passwordOutput"),
  toggleVisibilityBtn: document.getElementById("toggleVisibilityBtn"),
  eyeIcon: document.getElementById("eyeIcon"),
  copyBtn: document.getElementById("copyBtn"),
  emptyWarning: document.getElementById("emptyWarning"),
  strengthLabel: document.getElementById("strengthLabel"),
  strengthBar: document.getElementById("strengthBar"),
  lengthSlider: document.getElementById("lengthSlider"),
  lengthValue: document.getElementById("lengthValue"),
  includeUppercase: document.getElementById("includeUppercase"),
  includeLowercase: document.getElementById("includeLowercase"),
  includeNumbers: document.getElementById("includeNumbers"),
  includeSymbols: document.getElementById("includeSymbols"),
  generateBtn: document.getElementById("generateBtn"),
  resetBtn: document.getElementById("resetBtn"),
  crackTime: document.getElementById("crackTime"),
  genChecklist: document.getElementById("genChecklist"),

  // Check Password Strength — modal popup
  checkStrengthBtn: document.getElementById("checkStrengthBtn"),
  navCheckerLink: document.getElementById("navCheckerLink"),
  strengthModalOverlay: document.getElementById("strengthModalOverlay"),
  modalCloseIcon: document.getElementById("modalCloseIcon"),
  modalCloseBtn: document.getElementById("modalCloseBtn"),
  modalPasswordInput: document.getElementById("modalPasswordInput"),
  modalToggleBtn: document.getElementById("modalToggleBtn"),
  modalEyeIcon: document.getElementById("modalEyeIcon"),
  modalAnalyzeBtn: document.getElementById("modalAnalyzeBtn"),
  modalStrengthLabel: document.getElementById("modalStrengthLabel"),
  modalStrengthBar: document.getElementById("modalStrengthBar"),
  modalScoreText: document.getElementById("modalScoreText"),
  modalCrackTime: document.getElementById("modalCrackTime"),
  modalChecklist: document.getElementById("modalChecklist"),
  modalRecommendList: document.getElementById("modalRecommendList"),

  // History
  historyList: document.getElementById("historyList"),
  clearHistoryBtn: document.getElementById("clearHistoryBtn"),

  // Toast
  toast: document.getElementById("toast"),
};

/* ---------------------------------------------------------
   3. TOAST NOTIFICATION HELPER
--------------------------------------------------------- */
let toastTimeout = null;
function showToast(message) {
  el.toast.textContent = message;
  el.toast.classList.add("show");
  clearTimeout(toastTimeout);
  toastTimeout = setTimeout(() => {
    el.toast.classList.remove("show");
  }, 2200);
}

/* ---------------------------------------------------------
   4. TRUE RANDOM PASSWORD GENERATION
   Uses crypto.getRandomValues() for cryptographically strong
   randomness instead of Math.random().
--------------------------------------------------------- */
function getSecureRandomInt(max) {
  const array = new Uint32Array(1);
  window.crypto.getRandomValues(array);
  return array[0] % max;
}

function buildCharacterPool() {
  let pool = "";
  const active = [];

  if (el.includeUppercase.checked) {
    pool += CHAR_SETS.uppercase;
    active.push(CHAR_SETS.uppercase);
  }
  if (el.includeLowercase.checked) {
    pool += CHAR_SETS.lowercase;
    active.push(CHAR_SETS.lowercase);
  }
  if (el.includeNumbers.checked) {
    pool += CHAR_SETS.numbers;
    active.push(CHAR_SETS.numbers);
  }
  if (el.includeSymbols.checked) {
    pool += CHAR_SETS.symbols;
    active.push(CHAR_SETS.symbols);
  }

  return { pool, active };
}

function generateSecurePassword(length) {
  const { pool, active } = buildCharacterPool();
  if (!pool) return null;

  // Step 1: Guarantee at least one character from every selected set.
  let passwordChars = active.map((set) => set[getSecureRandomInt(set.length)]);

  // Step 2: Fill the remaining length with truly random characters from the full pool.
  for (let i = passwordChars.length; i < length; i++) {
    passwordChars.push(pool[getSecureRandomInt(pool.length)]);
  }

  // Step 3: Shuffle using the Fisher-Yates algorithm with secure randomness,
  // so the guaranteed characters aren't always at the start.
  for (let i = passwordChars.length - 1; i > 0; i--) {
    const j = getSecureRandomInt(i + 1);
    [passwordChars[i], passwordChars[j]] = [passwordChars[j], passwordChars[i]];
  }

  return passwordChars.join("");
}

/* ---------------------------------------------------------
   5. PASSWORD ANALYSIS ENGINE
   Shared logic used by BOTH the generator's strength meter
   and the independent password strength checker.
--------------------------------------------------------- */
function hasSequentialPattern(password) {
  const sequencesToCheck = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
  ];
  const lower = password.toLowerCase();

  for (const seq of sequencesToCheck) {
    for (let i = 0; i <= seq.length - 3; i++) {
      const forward = seq.substring(i, i + 3);
      const backward = forward.split("").reverse().join("");
      if (lower.includes(forward) || lower.includes(backward)) {
        return true;
      }
    }
  }
  return false;
}

function hasRepeatedCharacters(password) {
  // Detects 3 or more identical characters in a row, e.g. "aaa" or "111".
  return /(.)\1{2,}/.test(password);
}

function isCommonPassword(password) {
  return COMMON_PASSWORDS.includes(password.toLowerCase());
}

function countCharTypes(password) {
  return {
    length: password.length,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasNumber: /[0-9]/.test(password),
    hasSymbol: /[^A-Za-z0-9]/.test(password),
  };
}

/**
 * Calculates an approximate "entropy pool size" — how many possible
 * characters could have been used at each position, based on which
 * character categories are actually present in the password.
 */
function estimatePoolSize(types) {
  let pool = 0;
  if (types.hasUpper) pool += 26;
  if (types.hasLower) pool += 26;
  if (types.hasNumber) pool += 10;
  if (types.hasSymbol) pool += 8; // matches our symbol set size
  return pool || 1;
}

/**
 * Core analysis function. Returns a full breakdown object used to
 * drive the UI (score, level, checklist, crack time, recommendations).
 */
function analyzePassword(password) {
  const types = countCharTypes(password);
  const common = isCommonPassword(password);
  const sequential = hasSequentialPattern(password);
  const repeated = hasRepeatedCharacters(password);

  // ---- Scoring model (0-100) ----
  let score = 0;

  // Length contributes the most (up to 40 points)
  if (types.length >= 16) score += 40;
  else if (types.length >= 12) score += 30;
  else if (types.length >= 8) score += 18;
  else if (types.length > 0) score += 8;

  // Character diversity (up to 40 points, 10 each)
  if (types.hasUpper) score += 10;
  if (types.hasLower) score += 10;
  if (types.hasNumber) score += 10;
  if (types.hasSymbol) score += 10;

  // Bonus for genuine randomness / longer passwords (up to 20 points)
  const uniqueChars = new Set(password).size;
  const diversityRatio = password.length > 0 ? uniqueChars / password.length : 0;
  score += Math.round(diversityRatio * 20);

  // ---- Penalties for real weaknesses ----
  if (common) score -= 50;
  if (sequential) score -= 15;
  if (repeated) score -= 15;
  if (types.length > 0 && types.length < 8) score -= 10;

  // Clamp between 0 and 100
  score = Math.max(0, Math.min(100, score));
  if (password.length === 0) score = 0;

  // ---- Strength level ----
  let level, colorVar;
  if (password.length === 0) {
    level = "--";
    colorVar = "rgba(255,255,255,0.15)";
  } else if (common || score < 25) {
    level = "🔴 Weak";
    colorVar = "#e0554b";
  } else if (score < 45) {
    level = "🟠 Fair";
    colorVar = "#e08a3c";
  } else if (score < 65) {
    level = "🟡 Medium";
    colorVar = "#d9c23a";
  } else if (score < 85) {
    level = "🟢 Strong";
    colorVar = "#839958";
  } else {
    level = "💚 Very Strong";
    colorVar = "#2fbf71";
  }

  // ---- Crack time estimation ----
  const poolSize = estimatePoolSize(types);
  const combinations = Math.pow(poolSize, types.length || 1);
  // Assume a fast offline attack rate of 10 billion guesses/second.
  const guessesPerSecond = 10_000_000_000;
  let secondsToCrack = combinations / guessesPerSecond / 2; // average case

  if (common) secondsToCrack = 0.001; // common passwords are cracked instantly (dictionary attack)

  const crackTime = formatCrackTime(secondsToCrack, password.length);

  // ---- Recommendations ----
  const recommendations = [];
  if (types.length < 12) recommendations.push("Increase password length to at least 12 characters.");
  if (!types.hasUpper) recommendations.push("Add at least one uppercase letter (A–Z).");
  if (!types.hasLower) recommendations.push("Add at least one lowercase letter (a–z).");
  if (!types.hasNumber) recommendations.push("Add at least one number (0–9).");
  if (!types.hasSymbol) recommendations.push("Add at least one special character (e.g. ! @ # $).");
  if (common) recommendations.push("Avoid common dictionary passwords — this one is widely known to attackers.");
  if (repeated) recommendations.push("Avoid repeating the same character multiple times in a row.");
  if (sequential) recommendations.push("Avoid predictable sequences like 'abc' or '123'.");
  if (recommendations.length === 0) recommendations.push("Great job! This password follows strong security practices.");

  return {
    score,
    level,
    colorVar,
    crackTime,
    types,
    common,
    sequential,
    repeated,
    recommendations,
  };
}

function formatCrackTime(seconds, length) {
  if (!length || length === 0) return "--";
  if (seconds < 1) return "Instantly";
  if (seconds < 60) return "Few Seconds";
  if (seconds < 3600) return "Few Minutes";
  if (seconds < 86400) return "Few Hours";
  if (seconds < 2592000) return "Few Days";
  if (seconds < 31536000) return "Few Months";
  if (seconds < 3153600000) return "Few Years";
  return "Centuries";
}

/* ---------------------------------------------------------
   6. GENERATOR — UI UPDATE FUNCTIONS
--------------------------------------------------------- */
function updateGeneratorChecklist(password) {
  const types = countCharTypes(password);
  const rules = {
    length: types.length >= 12,
    upper: types.hasUpper,
    lower: types.hasLower,
    number: types.hasNumber,
    symbol: types.hasSymbol,
  };

  el.genChecklist.querySelectorAll(".checklist-item").forEach((item) => {
    const rule = item.dataset.rule;
    item.classList.remove("valid", "invalid");
    if (password.length === 0) return;
    item.classList.add(rules[rule] ? "valid" : "invalid");
  });
}

function updateGeneratorStrength(password) {
  const analysis = analyzePassword(password);
  el.strengthLabel.textContent = analysis.level;
  el.strengthBar.style.width = `${analysis.score}%`;
  el.strengthBar.style.background = analysis.colorVar;
  el.crackTime.textContent = analysis.crackTime;
  updateGeneratorChecklist(password);
  return analysis;
}

/* ---------------------------------------------------------
   7. GENERATE PASSWORD — MAIN HANDLER
--------------------------------------------------------- */
function handleGeneratePassword() {
  const length = parseInt(el.lengthSlider.value, 10);
  const password = generateSecurePassword(length);

  if (!password) {
    el.emptyWarning.classList.remove("hidden");
    el.passwordOutput.value = "";
    updateGeneratorStrength("");
    return;
  }

  el.emptyWarning.classList.add("hidden");
  el.passwordOutput.value = password;
  updateGeneratorStrength(password);
  saveToHistory(password);
}

/* ---------------------------------------------------------
   8. CHECKBOX VALIDATION — at least one must stay checked
--------------------------------------------------------- */
const checkboxes = [
  el.includeUppercase,
  el.includeLowercase,
  el.includeNumbers,
  el.includeSymbols,
];

function validateCheckboxes() {
  const anyChecked = checkboxes.some((cb) => cb.checked);
  if (!anyChecked) {
    el.emptyWarning.classList.remove("hidden");
  } else {
    el.emptyWarning.classList.add("hidden");
  }
  return anyChecked;
}

checkboxes.forEach((cb) => {
  cb.addEventListener("change", () => {
    validateCheckboxes();
  });
});

/* ---------------------------------------------------------
   9. LENGTH SLIDER
--------------------------------------------------------- */
el.lengthSlider.addEventListener("input", () => {
  el.lengthValue.textContent = el.lengthSlider.value;
});

/* ---------------------------------------------------------
   10. VISIBILITY TOGGLE (Generator)
--------------------------------------------------------- */
let isPasswordVisible = false;
el.toggleVisibilityBtn.addEventListener("click", () => {
  isPasswordVisible = !isPasswordVisible;
  el.passwordOutput.classList.toggle("visible", isPasswordVisible);
  el.eyeIcon.textContent = isPasswordVisible ? "🙈" : "👁️";
});

/* ---------------------------------------------------------
   11. COPY TO CLIPBOARD (Generator)
--------------------------------------------------------- */
el.copyBtn.addEventListener("click", async () => {
  const password = el.passwordOutput.value;
  if (!password) {
    showToast("⚠️ Generate a password first!");
    return;
  }
  try {
    await navigator.clipboard.writeText(password);
    showToast("✅ Password Copied Successfully!");
  } catch (err) {
    // Fallback for older browsers without Clipboard API support
    el.passwordOutput.select();
    document.execCommand("copy");
    showToast("✅ Password Copied Successfully!");
  }
});

/* ---------------------------------------------------------
   12. GENERATE & RESET BUTTONS
--------------------------------------------------------- */
el.generateBtn.addEventListener("click", () => {
  if (!validateCheckboxes()) return;
  handleGeneratePassword();
});

el.resetBtn.addEventListener("click", () => {
  el.lengthSlider.value = 16;
  el.lengthValue.textContent = "16";
  checkboxes.forEach((cb) => (cb.checked = true));
  el.emptyWarning.classList.add("hidden");
  el.passwordOutput.value = "";
  el.passwordOutput.placeholder = "Click Generate Password to begin";
  isPasswordVisible = false;
  el.passwordOutput.classList.remove("visible");
  el.eyeIcon.textContent = "👁️";
  updateGeneratorStrength("");
});

/* ---------------------------------------------------------
   13. PASSWORD HISTORY (localStorage)
--------------------------------------------------------- */
function getHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function setHistory(history) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  } catch {
    // localStorage may be unavailable (e.g. private browsing) — fail silently.
  }
}

function saveToHistory(password) {
  const history = getHistory();
  history.unshift({
    password,
    time: new Date().toLocaleString(),
  });
  const trimmed = history.slice(0, MAX_HISTORY);
  setHistory(trimmed);
  renderHistory();
}

function renderHistory() {
  const history = getHistory();
  el.historyList.innerHTML = "";

  if (history.length === 0) {
    el.historyList.innerHTML = '<li class="history-empty">No passwords generated yet.</li>';
    return;
  }

  history.forEach((entry) => {
    const li = document.createElement("li");
    li.className = "history-item";
    li.innerHTML = `
      <span class="history-password">${escapeHtml(entry.password)}</span>
      <span class="history-meta">
        <span class="history-time">${escapeHtml(entry.time)}</span>
        <button type="button" class="history-copy-btn" aria-label="Copy this password">Copy</button>
      </span>
    `;
    li.querySelector(".history-copy-btn").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(entry.password);
        showToast("✅ Password Copied Successfully!");
      } catch {
        showToast("⚠️ Could not copy password.");
      }
    });
    el.historyList.appendChild(li);
  });
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

el.clearHistoryBtn.addEventListener("click", () => {
  setHistory([]);
  renderHistory();
  showToast("🗑️ History Cleared");
});

/* ---------------------------------------------------------
   14. CHECK PASSWORD STRENGTH (modal popup, independent feature)
--------------------------------------------------------- */
function updateModalChecklist(password, analysis) {
  const rules = {
    length: analysis.types.length >= 12,
    upper: analysis.types.hasUpper,
    lower: analysis.types.hasLower,
    number: analysis.types.hasNumber,
    symbol: analysis.types.hasSymbol,
    common: password.length > 0 && !analysis.common,
    sequence: password.length > 0 && !analysis.sequential,
    repeat: password.length > 0 && !analysis.repeated,
  };

  el.modalChecklist.querySelectorAll(".checklist-item").forEach((item) => {
    const rule = item.dataset.rule;
    item.classList.remove("valid", "invalid");
    if (password.length === 0) return;
    item.classList.add(rules[rule] ? "valid" : "invalid");
  });
}

function updateModalRecommendations(recommendations, score) {
  el.modalRecommendList.innerHTML = "";

  // If the password already scores very well, show a single positive message
  // instead of a nitpicking list, per the "strong password" requirement.
  const list =
    score >= 85
      ? ["Excellent! This is a strong password following modern cybersecurity practices."]
      : recommendations;

  list.forEach((rec) => {
    const li = document.createElement("li");
    li.textContent = rec;
    el.modalRecommendList.appendChild(li);
  });
}

function runModalAnalysis() {
  const password = el.modalPasswordInput.value;

  if (password.length === 0) {
    el.modalStrengthLabel.textContent = "--";
    el.modalStrengthBar.style.width = "0%";
    el.modalStrengthBar.style.background = "rgba(255,255,255,0.15)";
    el.modalScoreText.textContent = "Security Score: 0%";
    el.modalCrackTime.textContent = "--";
    updateModalChecklist(password, analyzePassword(password));
    updateModalRecommendations(["Enter a password above and click Analyze Password to see suggestions."], 0);
    return;
  }

  const analysis = analyzePassword(password);

  el.modalStrengthLabel.textContent = analysis.level;
  el.modalStrengthBar.style.width = `${analysis.score}%`;
  el.modalStrengthBar.style.background = analysis.colorVar;
  el.modalScoreText.textContent = `Security Score: ${analysis.score}%`;
  el.modalCrackTime.textContent = analysis.crackTime;

  updateModalChecklist(password, analysis);
  updateModalRecommendations(analysis.recommendations, analysis.score);
}

// Live analysis as the user types, in addition to the explicit Analyze button.
el.modalPasswordInput.addEventListener("input", runModalAnalysis);

el.modalAnalyzeBtn.addEventListener("click", () => {
  runModalAnalysis();
  if (el.modalPasswordInput.value.length === 0) {
    showToast("⚠️ Please enter a password to analyze.");
  } else {
    showToast("🔍 Password Analyzed!");
  }
});

/* ---------------------------------------------------------
   15. VISIBILITY TOGGLE (Modal)
--------------------------------------------------------- */
let isModalPasswordVisible = false;
el.modalToggleBtn.addEventListener("click", () => {
  isModalPasswordVisible = !isModalPasswordVisible;
  el.modalPasswordInput.classList.toggle("visible", isModalPasswordVisible);
  el.modalEyeIcon.textContent = isModalPasswordVisible ? "🙈" : "👁️";
});

/* ---------------------------------------------------------
   16. MODAL OPEN / CLOSE HANDLING
   The "Check Password Strength" button (beside Generate Password)
   and the "Checker" nav link both open this popup. Closing it never
   touches the Password Generator section, its history, or its state.
--------------------------------------------------------- */
function openStrengthModal() {
  el.strengthModalOverlay.classList.remove("hidden");
  document.body.classList.add("modal-open");
  el.modalPasswordInput.focus();
}

function closeStrengthModal() {
  el.strengthModalOverlay.classList.add("hidden");
  document.body.classList.remove("modal-open");
}

el.checkStrengthBtn.addEventListener("click", openStrengthModal);

if (el.navCheckerLink) {
  el.navCheckerLink.addEventListener("click", (e) => {
    e.preventDefault();
    openStrengthModal();
  });
}

el.modalCloseIcon.addEventListener("click", closeStrengthModal);
el.modalCloseBtn.addEventListener("click", closeStrengthModal);

// Click outside the modal box (on the dark overlay) closes it too.
el.strengthModalOverlay.addEventListener("click", (e) => {
  if (e.target === el.strengthModalOverlay) {
    closeStrengthModal();
  }
});

// Escape key closes the modal.
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !el.strengthModalOverlay.classList.contains("hidden")) {
    closeStrengthModal();
  }
});

/* ---------------------------------------------------------
   17. INITIALIZATION
--------------------------------------------------------- */
function init() {
  el.lengthValue.textContent = el.lengthSlider.value;
  updateGeneratorStrength("");
  runModalAnalysis();
  renderHistory();
}

document.addEventListener("DOMContentLoaded", init);