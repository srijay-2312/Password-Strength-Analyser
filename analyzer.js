/**
 * PassGuard — Password Strength Analyzer Engine
 * All analysis is performed locally in the browser.
 * No password data is ever transmitted or stored.
 */

'use strict';

// =====================================================
// 1. SMALL BUILT-IN COMMON PASSWORD LIST (not a live breach lookup)
// =====================================================
const COMMON_PASSWORDS = new Set([
  "123456","123456789","12345678","password","12345","1234567","1234567890",
  "qwerty","abc123","111111","123123","admin","letmein","welcome","monkey",
  "1234","dragon","master","shadow","iloveyou","sunshine","princess","football",
  "charlie","donald","batman","qwerty123","trustno1","superman","michael",
  "jessica","password1","hello","whatever","qazwsx","passw0rd","p@ssword",
  "pass","test","guest","login","access","123321","654321","000000","111222",
  "555555","666666","777777","888888","999999","1q2w3e","1qaz2wsx","zxcvbn",
  "asdfgh","qweasd","qweasdzxc","qwertyuiop","1234qwer","asdf1234","zaq12wsx",
  "abc1234","password123","passw0rd1","pa55word","p4ssword","p@55w0rd",
  "pa$$word","dragon1","flower","secret","baseball","soccer","hockey",
  "basketball","ninja","tigger","thomas","george","jordan","robert","daniel",
  "andrew","nicholas","joshua","matthew","amanda","jessica1","michael1",
  "hunter","ranger","buster","harley","dakota","cookie","maggie","ginger",
  "thunder","maverick","yankees","dallas","coffee","guitar","orange","cheese",
  "purple","silver","yellow","winter","summer","spring","autumn","matrix",
  "spider","batman1","superman1","starwars","pokemon","naruto","yugioh",
  "minecraft","roblox","fortnite","gaming","xbox360","playstation","nintendo",
  "computer","internet","network","hacker","system","server","linux","windows",
  "android","iphone","samsung","apple","google","amazon","facebook","twitter",
  "instagram","snapchat","tiktok","youtube","netflix","spotify","discord",
  "email","password!","P@ssw0rd","Passw0rd!","Password1!","Admin123!",
  "Welcome1","Welcome1!","Qwerty123","Letmein1","Football1","shadow123",
  "sunshine1","princess1","iloveyou1","monkey123","dragon123","master123",
  "michael123","jennifer","trustno1!","pass1234","test1234","admin1234",
]);

// =====================================================
// 2. PATTERN DETECTORS
// =====================================================
const SEQUENTIAL_SEQS = [
  "0123456789","9876543210",
  "abcdefghijklmnopqrstuvwxyz","zyxwvutsrqponmlkjihgfedcba",
  "qwertyuiop","poiuytrewq","asdfghjkl","lkjhgfdsa","zxcvbnm","mnbvcxz",
  "qwerty","trewq","asdfg","gfdsa","zxcvb","bvcxz",
];

function detectPatterns(pwd) {
  const lower = pwd.toLowerCase();
  const issues = [];

  // Repeated characters (aaaa)
  if (/(.)\1{2,}/i.test(pwd)) issues.push("repeated characters (e.g. 'aaa')");

  // Sequential numbers/letters
  for (const seq of SEQUENTIAL_SEQS) {
    for (let i = 0; i <= seq.length - 3; i++) {
      const sub = seq.slice(i, i + 3);
      if (lower.includes(sub)) {
        issues.push(`sequential pattern "${sub}…"`);
        break;
      }
    }
  }

  // Only digits
  if (/^\d+$/.test(pwd)) issues.push("only numbers — no letters or symbols");

  // Only letters
  if (/^[a-zA-Z]+$/.test(pwd)) issues.push("only letters — no numbers or symbols");

  // Leet speak check (common substitutions that don't actually help much)
  if (/[aA][sS][sS]|[pP][@aA][sS][sS]|[pP]4[sS][sS]/.test(pwd))
    issues.push("predictable leet-speak substitution");

  // Starts or ends with just digits padding
  if (/^[a-zA-Z]+\d{1,3}$/.test(pwd) || /^\d{1,3}[a-zA-Z]+$/.test(pwd))
    issues.push("number padding at start/end (easy to guess)");

  return { found: issues.length > 0, issues };
}

// =====================================================
// 3. CHARACTER SET SIZE & ENTROPY
// =====================================================
function charsetSize(pwd) {
  let size = 0;
  if (/[a-z]/.test(pwd)) size += 26;
  if (/[A-Z]/.test(pwd)) size += 26;
  if (/\d/.test(pwd))    size += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) size += 32; // special chars (approx)
  return size || 1;
}

function entropy(pwd) {
  if (!pwd) return 0;
  const cs = charsetSize(pwd);
  return Math.floor(pwd.length * Math.log2(cs));
}

// =====================================================
// 4. CRACK TIME ESTIMATION (Brute-force at 10^10 guesses/sec)
// =====================================================
function crackTime(bits) {
  const guesses = Math.pow(2, bits);
  const guessesPerSec = 1e10; // modern GPU cluster
  const seconds = guesses / guessesPerSec;

  if (seconds < 1)       return "Instantly";
  if (seconds < 60)      return `${Math.round(seconds)} seconds`;
  if (seconds < 3600)    return `${Math.round(seconds/60)} minutes`;
  if (seconds < 86400)   return `${Math.round(seconds/3600)} hours`;
  if (seconds < 2592000) return `${Math.round(seconds/86400)} days`;
  if (seconds < 31536000) return `${Math.round(seconds/2592000)} months`;
  const years = seconds / 31536000;
  if (years < 1000)       return `${Math.round(years)} years`;
  if (years < 1e6)        return `${(years/1000).toFixed(1)}K years`;
  if (years < 1e9)        return `${(years/1e6).toFixed(1)}M years`;
  if (years < 1e12)       return `${(years/1e9).toFixed(1)}B years`;
  return `${(years/1e12).toFixed(1)}T+ years`;
}

// =====================================================
// 5. MAIN SCORER
// =====================================================
function scorePassword(pwd) {
  if (!pwd) return null;

  let score = 0;
  const analysis = {};

  // --- Length ---
  const len = pwd.length;
  analysis.length = len;
  if (len >= 20) score += 30;
  else if (len >= 16) score += 25;
  else if (len >= 12) score += 18;
  else if (len >= 8)  score += 10;
  else if (len >= 6)  score += 4;
  else                score += 0;

  // --- Character Variety ---
  const hasUpper   = /[A-Z]/.test(pwd);
  const hasLower   = /[a-z]/.test(pwd);
  const hasNum     = /\d/.test(pwd);
  const hasSpecial = /[^a-zA-Z0-9]/.test(pwd);
  const typeCount  = [hasUpper, hasLower, hasNum, hasSpecial].filter(Boolean).length;
  analysis.types   = { hasUpper, hasLower, hasNum, hasSpecial, count: typeCount };

  if (typeCount === 4) score += 30;
  else if (typeCount === 3) score += 20;
  else if (typeCount === 2) score += 10;
  else score += 2;

  // --- Pattern Detection ---
  const patternResult = detectPatterns(pwd);
  analysis.patterns = patternResult;
  if (!patternResult.found) score += 20;
  else if (patternResult.issues.length === 1) score += 8;

  // --- Common/Breached Check ---
  const isCommon = COMMON_PASSWORDS.has(pwd.toLowerCase());
  analysis.isCommon = isCommon;
  if (!isCommon) score += 15;

  // --- Entropy ---
  const entropyBits = entropy(pwd);
  analysis.entropy = entropyBits;
  if (entropyBits >= 80)       score += 5;
  else if (entropyBits >= 60)  score += 3;
  else if (entropyBits >= 40)  score += 1;

  // Cap and floor
  if (isCommon) score = Math.min(score, 20);
  score = Math.min(100, Math.max(0, score));

  // --- Classify ---
  let strength, strengthClass;
  if      (score >= 85) { strength = "Very Strong";  strengthClass = "s-very-strong"; }
  else if (score >= 65) { strength = "Strong";        strengthClass = "s-strong"; }
  else if (score >= 45) { strength = "Moderate";      strengthClass = "s-moderate"; }
  else if (score >= 25) { strength = "Weak";          strengthClass = "s-weak"; }
  else                  { strength = "Very Weak";     strengthClass = "s-very-weak"; }

  analysis.crackTime = crackTime(entropyBits);

  return { score, strength, strengthClass, analysis };
}

// =====================================================
// 6. RECOMMENDATION ENGINE
// =====================================================
function generateRecommendations(result) {
  const recs = [];
  const { score, analysis } = result;
  const { length, types, patterns, isCommon, entropy } = analysis;

  if (isCommon) {
    recs.push({ icon: "🚨", text: "This password matches our small built-in common-password list. Avoid it — attackers try common passwords first." });
  }

  if (length < 8) {
    recs.push({ icon: "📏", text: "Increase length to at least 12 characters. Length is the single biggest factor in password strength." });
  } else if (length < 12) {
    recs.push({ icon: "📏", text: `Your password is ${length} characters. Aim for 16+ characters for strong security.` });
  } else if (length < 16) {
    recs.push({ icon: "📏", text: "Good length! For critical accounts, consider 20+ characters." });
  }

  if (!types.hasUpper) recs.push({ icon: "🔠", text: "Add uppercase letters (A–Z) to dramatically increase your character set." });
  if (!types.hasLower) recs.push({ icon: "🔡", text: "Include lowercase letters (a–z) for better character variety." });
  if (!types.hasNum)   recs.push({ icon: "🔢", text: "Add numbers (0–9) to expand your character space." });
  if (!types.hasSpecial) recs.push({ icon: "✨", text: "Add special characters (!@#$%^&*) — they exponentially increase complexity." });

  if (patterns.found) {
    patterns.issues.slice(0, 2).forEach(p => {
      recs.push({ icon: "⚠️", text: `Avoid ${p} — predictable patterns are cracked first by attackers.` });
    });
  }

  if (entropy < 40) {
    recs.push({ icon: "🎲", text: "Consider using a passphrase: 4–5 random words strung together (e.g., River-Laptop-Jazz-47!) are easy to remember and very hard to crack." });
  }

  if (score >= 65) {
    recs.push({ icon: "✅", text: "Great password! Make sure you use a unique password for every account. A password manager can help." });
  }

  if (recs.length === 0) {
    recs.push({ icon: "🏆", text: "Excellent password! Remember to use unique passwords on every service." });
  }

  return recs;
}

// =====================================================
// 7. ALTERNATIVE PASSWORD GENERATOR
// =====================================================
const WORDS = [
  "Anvil","Blaze","Cedar","Drift","Ember","Flare","Glint","Haven","Ivory","Jade",
  "Knoll","Lunar","Marsh","Noble","Orbit","Pearl","Quest","Ridge","Storm","Thorn",
  "Umbra","Veldt","Whirl","Xenon","Yield","Zenith","Acorn","Birch","Cobalt","Dune",
  "Epoch","Fjord","Gleam","Haze","Indigo","Jewel","Krypton","Latch","Mango","Neon",
  "Opal","Prism","Quartz","Raven","Sapphire","Titan","Ultra","Vortex","Woven","Xylo"
];

const SPECIALS = ["!", "@", "#", "$", "%", "^", "&", "*", "~", "=", "+", "?"];

function randInt(min, max) {
  // Use the Web Crypto API for generated password material.
  const range = max - min + 1;
  const limit = 0x100000000 - (0x100000000 % range);
  const values = new Uint32Array(1);
  let value;

  do {
    crypto.getRandomValues(values);
    value = values[0];
  } while (value >= limit);

  return min + (value % range);
}

function randFrom(arr) { return arr[randInt(0, arr.length - 1)]; }

function shuffleSecure(items) {
  const shuffled = [...items];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = randInt(0, i);
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }
  return shuffled;
}

function generateAlternatives() {
  const alts = [];

  // 1. Random passphrase (4 words + number + special)
  for (let i = 0; i < 2; i++) {
    const w1 = randFrom(WORDS), w2 = randFrom(WORDS);
    const w3 = randFrom(WORDS), w4 = randFrom(WORDS);
    const num = randInt(10, 99);
    const sp = randFrom(SPECIALS);
    alts.push(`${w1}-${w2}-${w3}-${w4}${num}${sp}`);
  }

  // 2. Random character string (high entropy)
  for (let i = 0; i < 2; i++) {
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghjkmnpqrstuvwxyz";
    const nums  = "23456789";
    const syms  = "!@#$%^&*~+=?";
    let pwd = "";
    const len = randInt(16, 20);
    const allChars = upper + lower + nums + syms;
    // Ensure at least one of each
    pwd += randFrom([...upper]);
    pwd += randFrom([...lower]);
    pwd += randFrom([...nums]);
    pwd += randFrom([...syms]);
    for (let j = 4; j < len; j++) pwd += randFrom([...allChars]);
    // Shuffle
    pwd = shuffleSecure(pwd.split('')).join('');
    alts.push(pwd);
  }

  return alts;
}

// =====================================================
// 8. UI UPDATER
// =====================================================
const $ = id => document.getElementById(id);

function getStrengthColor(cls) {
  const map = {
    "s-very-weak":   "var(--c-very-weak)",
    "s-weak":        "var(--c-weak)",
    "s-moderate":    "var(--c-moderate)",
    "s-strong":      "var(--c-strong)",
    "s-very-strong": "var(--c-very-strong)",
  };
  return map[cls] || "rgba(255,255,255,0.2)";
}

function resetUI() {
  // Reset body strength class
  document.body.className = '';

  // Bars
  for (let i = 1; i <= 5; i++) {
    const bar = $(`bar${i}`);
    bar.style.background = 'rgba(255,255,255,0.07)';
    bar.style.boxShadow = 'none';
  }

  // Labels
  $("strengthLabel").textContent = "Enter a password above";
  $("scoreChip").textContent = "—";

  // Stats
  $("statLengthVal").textContent = "0 chars";
  $("statEntropyVal").textContent = "0 bits";
  $("statCrackVal").textContent = "Instant";

  // Analysis values
  const neutralize = (id) => {
    const el = $(id);
    if (el) { el.className = "analysis-icon neutral"; }
  };
  ["iconLength","iconVariety","iconPattern","iconBreach","iconEntropy"].forEach(neutralize);

  $("valLength").textContent = "—";
  $("valVariety").textContent = "—";
  $("valPattern").textContent = "—";
  $("valBreach").textContent  = "—";
  $("valEntropy").textContent = "—";
  $("barLength").style.width = "0%";
  $("barEntropy").style.width = "0%";

  ["badgeUpper","badgeLower","badgeNum","badgeSpecial"].forEach(id => {
    $(id).className = "char-badge";
  });

  $("descPattern").textContent = "Checks for keyboard walks, sequences, and repetitions.";
  $("descBreach").textContent = "Compared with a small built-in list of common passwords.";

  // Recommendations
  $("recsList").innerHTML = `
    <li class="rec-item placeholder-item">
      <div class="rec-icon">💡</div>
      <span>Enter a password above to see personalized recommendations.</span>
    </li>`;

  // Alternatives
  $("altsList").innerHTML = `
    <div class="placeholder-item" style="display:flex;gap:.65rem;align-items:center;font-size:.83rem;color:var(--text-muted)">
      <div class="rec-icon">🔐</div>
      <span>Secure password suggestions will appear here.</span>
    </div>`;
}

function setIcon(id, state) {
  const el = $(id);
  el.className = `analysis-icon ${state}`;
}

function updateUI(pwd, result) {
  if (!result) { resetUI(); return; }

  const { score, strength, strengthClass, analysis } = result;
  const { length, types, patterns, isCommon, entropy: ent, crackTime: ct } = analysis;

  // Body class for color theming
  document.body.className = strengthClass;

  // Bars
  const activeCount = {
    "s-very-weak":   1,
    "s-weak":        2,
    "s-moderate":    3,
    "s-strong":      4,
    "s-very-strong": 5,
  }[strengthClass];

  const barColor = getStrengthColor(strengthClass);

  for (let i = 1; i <= 5; i++) {
    const bar = $(`bar${i}`);
    if (i <= activeCount) {
      bar.style.background = barColor;
      bar.style.boxShadow  = `0 0 8px ${barColor}`;
    } else {
      bar.style.background = 'rgba(255,255,255,0.07)';
      bar.style.boxShadow  = 'none';
    }
  }

  // Labels
  $("strengthLabel").textContent = strength;
  $("scoreChip").textContent = `${score}/100`;

  // Stats
  $("statLengthVal").textContent = `${length} char${length !== 1 ? 's' : ''}`;
  $("statEntropyVal").textContent = `${ent} bits`;
  $("statCrackVal").textContent = ct;

  // Analysis — Length
  const lengthPct = Math.min(100, (length / 24) * 100);
  $("barLength").style.width = `${lengthPct}%`;
  let lengthState = "bad";
  if (length >= 16) lengthState = "good";
  else if (length >= 10) lengthState = "warn";
  setIcon("iconLength", lengthState);
  $("valLength").textContent = `${length} chars`;
  $("valLength").style.color = lengthState === "good" ? "var(--green)" : lengthState === "warn" ? "var(--amber)" : "var(--red)";
  $("descLength").textContent =
    length < 8  ? "Very short! Minimum 8 characters required." :
    length < 12 ? "Below recommended. Aim for 12+ characters." :
    length < 16 ? "Good length. 16+ is ideal for sensitive accounts." :
    length < 20 ? "Strong length. Excellent foundation." :
                  "Excellent length — very hard to brute-force.";

  // Analysis — Character Variety
  const varState = types.count === 4 ? "good" : types.count >= 2 ? "warn" : "bad";
  setIcon("iconVariety", varState);
  $("valVariety").textContent = `${types.count}/4 types`;
  $("valVariety").style.color = varState === "good" ? "var(--green)" : varState === "warn" ? "var(--amber)" : "var(--red)";

  const badges = [
    ["badgeUpper", types.hasUpper],
    ["badgeLower", types.hasLower],
    ["badgeNum",   types.hasNum],
    ["badgeSpecial", types.hasSpecial],
  ];
  badges.forEach(([id, active]) => {
    $(id).className = `char-badge${active ? " active" : ""}`;
  });
  $("descVariety").textContent =
    types.count === 4 ? "All character types used — maximizing entropy." :
    types.count === 3 ? "Good variety. Adding the missing type will further strengthen your password." :
    types.count === 2 ? "Limited variety. Use all four types (upper, lower, numbers, symbols)." :
                        "Only one character type used. Add more diversity.";

  // Analysis — Pattern
  const patternState = patterns.found ? (patterns.issues.length > 1 ? "bad" : "warn") : "good";
  setIcon("iconPattern", patternState);
  $("valPattern").textContent = patterns.found ? `${patterns.issues.length} found` : "None detected";
  $("valPattern").style.color = patternState === "good" ? "var(--green)" : patternState === "warn" ? "var(--amber)" : "var(--red)";
  $("descPattern").textContent = patterns.found
    ? `Detected: ${patterns.issues.join('; ')}.`
    : "No common patterns, keyboard walks, or sequences detected.";

  // Analysis — Common-password list
  setIcon("iconBreach", isCommon ? "bad" : "good");
  $("valBreach").textContent = isCommon ? "⚠ Found in common list" : "✓ Not in common list";
  $("valBreach").style.color = isCommon ? "var(--red)" : "var(--green)";
  $("descBreach").textContent = isCommon
    ? "This password matches a common-password entry. Attackers often try these first in dictionary attacks."
    : "Not found in this small local list. This does not mean the password has never been exposed.";

  // Analysis — Entropy
  const entPct = Math.min(100, (ent / 100) * 100);
  $("barEntropy").style.width = `${entPct}%`;
  const entState = ent >= 70 ? "good" : ent >= 45 ? "warn" : "bad";
  setIcon("iconEntropy", entState);
  $("valEntropy").textContent = `${ent} bits`;
  $("valEntropy").style.color = entState === "good" ? "var(--green)" : entState === "warn" ? "var(--amber)" : "var(--red)";
  $("descEntropy").textContent =
    ent >= 80 ? `${ent} bits — excellent entropy. Extremely resistant to brute-force attacks.` :
    ent >= 60 ? `${ent} bits — strong entropy. Estimated crack time: ${ct}.` :
    ent >= 40 ? `${ent} bits — moderate entropy. Estimated crack time: ${ct}.` :
                `${ent} bits — low entropy. Crackable in ${ct} with modern hardware.`;

  // Recommendations
  const recs = generateRecommendations(result);
  $("recsList").innerHTML = recs.map((r, i) => `
    <li class="rec-item" style="animation-delay:${i * 0.06}s">
      <div class="rec-icon">${r.icon}</div>
      <span>${escapeHtml(r.text)}</span>
    </li>`).join('');

  // Alternatives
  const alts = generateAlternatives();
  $("altsList").innerHTML = alts.map((alt, i) => `
    <div class="alt-item" style="animation-delay:${i * 0.08}s">
      <span class="alt-password">${escapeHtml(alt)}</span>
      <button class="copy-btn" id="copyBtn${i}" onclick="copyAlt(this, '${escapeHtmlAttr(alt)}')" aria-label="Copy password">
        Copy
      </button>
    </div>`).join('');
}

function escapeHtml(str) {
  return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
            .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

function escapeHtmlAttr(str) {
  return str.replace(/'/g, "\\'").replace(/"/g, '&quot;');
}

function copyAlt(btn, text) {
  navigator.clipboard.writeText(text).then(() => {
    const original = btn.textContent;
    btn.textContent = "Copied!";
    btn.classList.add("copied");
    setTimeout(() => {
      btn.textContent = original;
      btn.classList.remove("copied");
    }, 2000);
  }).catch(() => {
    // Fallback
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    btn.textContent = "Copied!";
    btn.classList.add("copied");
    setTimeout(() => {
      btn.textContent = "Copy";
      btn.classList.remove("copied");
    }, 2000);
  });
}

// =====================================================
// 9. BACKGROUND PARTICLES
// =====================================================
function initParticles() {
  const container = $("bgParticles");
  const colors = ["rgba(167,139,250,0.4)","rgba(96,165,250,0.4)","rgba(34,211,238,0.3)","rgba(52,211,153,0.3)"];
  for (let i = 0; i < 18; i++) {
    const p = document.createElement('div');
    p.className = 'particle';
    const size = Math.random() * 4 + 1;
    p.style.cssText = `
      width: ${size}px;
      height: ${size}px;
      left: ${Math.random() * 100}%;
      background: ${colors[Math.floor(Math.random() * colors.length)]};
      animation-duration: ${Math.random() * 20 + 15}s;
      animation-delay: ${Math.random() * 15}s;
    `;
    container.appendChild(p);
  }
}

// =====================================================
// 10. MAIN INIT
// =====================================================
document.addEventListener('DOMContentLoaded', () => {
  initParticles();

  const input = $("passwordInput");
  const toggleBtn = $("toggleBtn");
  const clearBtn = $("clearBtn");
  const eyeIcon = $("eyeIcon");

  let debounceTimer = null;

  // Input handler
  input.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      const pwd = input.value;
      if (!pwd) {
        resetUI();
        return;
      }
      const result = scorePassword(pwd);
      updateUI(pwd, result);
    }, 120);
  });

  // Toggle visibility
  toggleBtn.addEventListener('click', () => {
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    // Update eye icon
    if (isHidden) {
      eyeIcon.innerHTML = `
        <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
        <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
        <line x1="1" y1="1" x2="23" y2="23"/>`;
    } else {
      eyeIcon.innerHTML = `
        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
        <circle cx="12" cy="12" r="3"/>`;
    }
  });

  // Clear button
  clearBtn.addEventListener('click', () => {
    input.value = '';
    input.type = 'password';
    eyeIcon.innerHTML = `
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
      <circle cx="12" cy="12" r="3"/>`;
    resetUI();
    input.focus();
  });

  // Init UI
  resetUI();
  input.focus();
});

// Expose globally for inline onclick
window.copyAlt = copyAlt;
