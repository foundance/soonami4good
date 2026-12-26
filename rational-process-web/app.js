const threeModulePromise = import("https://esm.sh/three@0.170.0");
// ==========================================================================
// THE RATIONAL PROCESS · 42 — ROUND 4 VANILLA JS + SCULPTURAL THREE.JS
// ==========================================================================

const QUESTIONS = [
  {
    num: "01",
    text: "Will artificial intelligence surpass human capability in virtually every cognitive field within the next 25 years?",
    meta: "Question 01 · Quantitative Scale (1–10)",
    mode: "Stance + Conviction",
    hint: "1–10 stance + conviction, or no opinion",
    how: "For questions 01 to 03, choose where you stand, from 1 (strongly disagree) to 10 (strongly agree), and how strongly you hold that view. You may also answer that you have no opinion.",
    type: "scale",
    lanes: [
      { name: "Scientific Vote (300)", left: 40, width: 34, dot: 61, label: "Band 4.5–7.9", signal: true },
      { name: "Think tanks", left: 36, width: 32, dot: 54, label: "Reasoned" },
      { name: "AI models", left: 54, width: 24, dot: 68, label: "Benchmark" },
      { name: "Stakeholders", left: 60, width: 28, dot: 77, label: "Disclosed" },
      { name: "Everyone (demo)", left: 24, width: 48, dot: 50, label: "By country" }
    ]
  },
  {
    num: "02",
    text: "On balance, will AI create more economic value and jobs than it destroys?",
    meta: "Question 02 · Quantitative Scale (1–10)",
    mode: "Stance + Conviction",
    hint: "1–10 stance + conviction, or no opinion",
    how: "For questions 01 to 03, choose where you stand, from 1 (strongly disagree) to 10 (strongly agree), and how strongly you hold that view. You may also answer that you have no opinion.",
    type: "scale",
    lanes: [
      { name: "Scientific Vote (300)", left: 30, width: 38, dot: 48, label: "Split 3.8–7.2", signal: true },
      { name: "Think tanks", left: 38, width: 28, dot: 52, label: "Reasoned" },
      { name: "AI models", left: 52, width: 24, dot: 64, label: "Benchmark" },
      { name: "Stakeholders", left: 62, width: 26, dot: 78, label: "Disclosed" },
      { name: "Everyone (demo)", left: 18, width: 42, dot: 36, label: "By country" }
    ]
  },
  {
    num: "03",
    text: "Is the alignment problem solvable, meaning can humanity reliably control AI systems that are more capable than itself?",
    meta: "Question 03 · Quantitative Scale (1–10)",
    mode: "Stance + Conviction",
    hint: "1–10 stance + conviction, or no opinion",
    how: "For questions 01 to 03, choose where you stand, from 1 (strongly disagree) to 10 (strongly agree), and how strongly you hold that view. You may also answer that you have no opinion.",
    type: "scale",
    lanes: [
      { name: "Scientific Vote (300)", left: 26, width: 40, dot: 46, label: "Uncertain", signal: true },
      { name: "Think tanks", left: 30, width: 32, dot: 44, label: "Reasoned" },
      { name: "AI models", left: 48, width: 26, dot: 60, label: "Benchmark" },
      { name: "Stakeholders", left: 55, width: 30, dot: 72, label: "Disclosed" },
      { name: "Everyone (demo)", left: 22, width: 44, dot: 40, label: "By country" }
    ]
  },
  {
    num: "04",
    text: "Considering how AI is likely to develop by 2040, which fields of study or training give today's 16–20-year-olds the best long-term job prospects?",
    meta: "Question 04 · Open Structured Question",
    mode: "Open Reasoning",
    hint: "Open question · structured reasoning",
    how: "Questions 04 and 05 are open questions, not agree-or-disagree questions. Respondents publish reasoned perspectives, or may explicitly state that they have no opinion.",
    type: "open",
    notes: [
      { group: "Scientific Vote & Think tanks", detail: "Structured written guidance published verbatim alongside institutional reasoning." },
      { group: "AI models & Stakeholders", detail: "Published side by side with declared financial interests next to named stakeholder ballots." },
      { group: "Everyone (demo)", detail: "Open public submissions grouped by country, never merged into a single blended answer." }
    ]
  },
  {
    num: "05",
    text: "If AI and humanoid robots take over a large share of today's jobs by 2040, how should society respond?",
    meta: "Question 05 · Open Structured Question",
    mode: "Open Reasoning",
    hint: "Open question · structured reasoning",
    how: "Questions 04 and 05 are open questions, not agree-or-disagree questions. Respondents publish reasoned perspectives, or may explicitly state that they have no opinion.",
    type: "open",
    notes: [
      { group: "Scientific Vote & Think tanks", detail: "Policy and economic frameworks published with full written justification." },
      { group: "AI models & Stakeholders", detail: "Side-by-side comparison making commercial incentives immediately visible." },
      { group: "Everyone (demo)", detail: "Country-level public responses presented alongside specialist panels for open debate." }
    ]
  }
];

const FIELDS = [
  {
    tag: "Panel 01 · Active Build",
    title: "Artificial Intelligence, 300 Independent Researchers",
    desc: "Open bibliometric selection excluding commercial AI lab financial ties. Five verbatim AI questions live in the Sepolia demo app, paired with think tanks, frontier AI models, disclosed stakeholders, and open public participation."
  },
  {
    tag: "Panel 02 · Planned Rollout",
    title: "Quantum, 300 Independent Researchers",
    desc: "Rebuilds the open bibliometric field definition for quantum computing, cryptography, and quantum hardware timelines, carrying over the exact five-group non-averaged voting architecture."
  },
  {
    tag: "Panel 03 · Planned Rollout",
    title: "Nutrition, 300 Independent Researchers",
    desc: "Separates independent clinical and epidemiological researchers from food-industry stakeholders so financial conflicts are visible next to every named ballot."
  },
  {
    tag: "Panel 04 · Planned Rollout",
    title: "Education, 300 Independent Researchers",
    desc: "Convenes leading learning-science researchers, educational institutes, and global public panels to evaluate long-term curriculum and skill questions."
  },
  {
    tag: "Panel 05 · Planned Rollout",
    title: "Climate, 300 Independent Researchers",
    desc: "Applies the verifiable Ethereum ballot box and side-by-side five-group ledger to energy transition, mitigation, and adaptation questions with zero corporate gatekeeping."
  }
];

function renderSpectrum(q) {
  const container = document.getElementById("spectrumLanes");
  const scaleLabel = document.getElementById("spectrumScaleLabels");
  const axis = document.getElementById("spectrumAxis");
  if (!container) return;

  if (q.type === "scale") {
    if (scaleLabel) scaleLabel.textContent = "Illustrative distribution · 1–10 scale";
    if (axis) axis.style.display = "grid";
    container.innerHTML = q.lanes.map((lane) => `
      <div class="spec-lane ${lane.signal ? 'spec-lane--signal' : ''}">
        <span class="spec-lane__name">${lane.name}</span>
        <div class="spec-lane__track">
          <div class="spec-lane__rail">
            <span class="spec-lane__whisker" style="left:${lane.left}%;width:${lane.width}%"></span>
            <span class="spec-lane__dot" style="left:${lane.dot}%"></span>
          </div>
        </div>
        <span class="spec-lane__val">${lane.label}</span>
      </div>
    `).join("");
  } else {
    if (scaleLabel) scaleLabel.textContent = "Open reasoned responses (not 1–10)";
    if (axis) axis.style.display = "none";
    container.innerHTML = q.notes.map((n) => `
      <div class="spec-open-note"><strong>${n.group}:</strong> ${n.detail}</div>
    `).join("");
  }
}

function selectQuestion(index, scrollToObs = false) {
  const q = QUESTIONS[index] || QUESTIONS[0];
  document.querySelectorAll("#heroQuestionList .ledger__item").forEach((el, i) => {
    el.classList.toggle("is-active", i === index);
  });
  document.querySelectorAll(".observatory__tabs .obs-tab").forEach((el, i) => {
    const active = i === index;
    el.classList.toggle("is-active", active);
    el.setAttribute("aria-selected", String(active));
  });

  const hintEl = document.getElementById("heroFormatHint");
  if (hintEl) hintEl.textContent = q.hint;

  const metaEl = document.getElementById("obsMetaTag");
  const pillEl = document.getElementById("obsModePill");
  const titleEl = document.getElementById("obsQuestionTitle");
  const howEl = document.getElementById("obsHowCopy");
  if (metaEl) metaEl.textContent = q.meta;
  if (pillEl) pillEl.textContent = q.mode;
  if (titleEl) titleEl.textContent = q.text;
  if (howEl) howEl.textContent = q.how;
  renderSpectrum(q);

  if (scrollToObs) {
    document.getElementById("questions")?.scrollIntoView({ behavior: "smooth" });
  }
}

document.querySelectorAll("#heroQuestionList .ledger__item").forEach((item) => {
  item.addEventListener("click", () => selectQuestion(Number(item.dataset.q), false));
  item.addEventListener("dblclick", () => selectQuestion(Number(item.dataset.q), true));
});
document.querySelectorAll(".observatory__tabs .obs-tab").forEach((tab) => {
  tab.addEventListener("click", () => selectQuestion(Number(tab.dataset.q), false));
});
selectQuestion(0);

// Interactive Five Fields Selector
function selectField(idx) {
  const f = FIELDS[idx] || FIELDS[0];
  document.querySelectorAll("#fieldsStrip .field-card").forEach((card, i) => {
    const active = i === idx;
    card.classList.toggle("is-selected", active);
    card.querySelector("button")?.setAttribute("aria-pressed", String(active));
  });
  const tagEl = document.getElementById("fieldPreviewTag");
  const titleEl = document.getElementById("fieldPreviewTitle");
  const descEl = document.getElementById("fieldPreviewDesc");
  if (tagEl) tagEl.textContent = f.tag;
  if (titleEl) titleEl.textContent = f.title;
  if (descEl) descEl.textContent = f.desc;
}
document.querySelectorAll("#fieldsStrip .field-card").forEach((card) => {
  card.addEventListener("click", () => selectField(Number(card.dataset.field)));
});

// Unified Copy-to-Clipboard Handler (Contracts, sciETH Vault, Email, Template)
document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const text = btn.getAttribute("data-copy") || "";
    const orig = btn.textContent;
    try { await navigator.clipboard.writeText(text); } catch {}
    btn.textContent = "Copied";
    btn.classList.add("is-copied");
    setTimeout(() => { btn.textContent = orig; btn.classList.remove("is-copied"); }, 1600);
  });
});

const copyTplBtn = document.getElementById("copyTemplateBtn");
if (copyTplBtn) {
  copyTplBtn.addEventListener("click", async () => {
    const tpl = document.getElementById("emailTemplateText")?.textContent || "";
    const orig = copyTplBtn.textContent;
    try { await navigator.clipboard.writeText(tpl); } catch {}
    copyTplBtn.textContent = "Copied";
    copyTplBtn.classList.add("is-copied");
    setTimeout(() => { copyTplBtn.textContent = orig; copyTplBtn.classList.remove("is-copied"); }, 1600);
  });
}

// Scroll-Linked Animated Architectural Rule-Line
const ruleFill = document.getElementById("ruleFill");
const railDots = Array.from(document.querySelectorAll(".rail-dot"));
const sections = Array.from(document.querySelectorAll("main > section[id]"));

function updateRuleLine() {
  const docH = document.documentElement.scrollHeight - window.innerHeight;
  const pct = docH > 0 ? Math.min(100, Math.max(0, (window.scrollY / docH) * 100)) : 0;
  if (ruleFill) ruleFill.style.height = pct.toFixed(2) + "%";

  let activeId = sections[0]?.id || "hero";
  const marker = window.scrollY + window.innerHeight * 0.35;
  for (const sec of sections) {
    if (sec.offsetTop <= marker) activeId = sec.id;
  }
  railDots.forEach((dot) => dot.classList.toggle("is-active", dot.dataset.section === activeId));
}
window.addEventListener("scroll", updateRuleLine, { passive: true });
window.addEventListener("resize", updateRuleLine, { passive: true });
updateRuleLine();

// IntersectionObserver Scroll Reveals
const revealEls = document.querySelectorAll(".reveal");
if ("IntersectionObserver" in window && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const io = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) { entry.target.classList.add("is-visible"); io.unobserve(entry.target); }
    });
  }, { threshold: 0.08, rootMargin: "0px 0px -40px 0px" });
  revealEls.forEach((el) => io.observe(el));
} else {
  revealEls.forEach((el) => el.classList.add("is-visible"));
}

// Sculptural Performant Three.js Topographic Consensus Observatory
async function initHeroTerrain() {
  const canvas = document.getElementById("heroCanvas");
  if (!canvas) return;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  try {
    const THREE = await threeModulePromise;
    const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "low-power" });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x0C1614, 0.065);

    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    camera.position.set(0.4, 3.6, 8.0);
    camera.lookAt(0, -0.35, 0);

    // Primary sculptural wireframe terrain
    const geom = new THREE.PlaneGeometry(22, 14, 76, 48);
    geom.rotateX(-Math.PI * 0.46);
    const pos = geom.attributes.position;
    const baseY = new Float32Array(pos.count);

    for (let i = 0; i < pos.count; i++) {
      const x = pos.getX(i);
      const z = pos.getZ(i);
      const peak1 = 2.05 * Math.exp(-((x - 1.2) ** 2 + (z + 0.4) ** 2) / 4.8);
      const peak2 = 1.45 * Math.exp(-((x + 3.4) ** 2 + (z - 0.8) ** 2) / 5.4);
      const peak3 = 0.95 * Math.exp(-((x - 4.6) ** 2 + (z - 1.6) ** 2) / 5.8);
      const ridge = 0.36 * Math.sin(x * 0.68) * Math.cos(z * 0.56);
      baseY[i] = peak1 + peak2 + peak3 + ridge - 1.25;
      pos.setY(i, baseY[i]);
    }
    geom.computeVertexNormals();

    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x3D9E92,
      wireframe: true,
      transparent: true,
      opacity: 0.44
    });
    scene.add(new THREE.Mesh(geom, wireMat));

    let pointerX = 0, pointerY = 0;
    window.addEventListener("pointermove", (e) => {
      pointerX = (e.clientX / window.innerWidth - 0.5) * 0.75;
      pointerY = (e.clientY / window.innerHeight - 0.5) * 0.4;
    }, { passive: true });

    function resize() {
      const w = canvas.clientWidth || window.innerWidth;
      const h = canvas.clientHeight || window.innerHeight;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    }
    resize();
    window.addEventListener("resize", resize, { passive: true });

    let visible = true;
    if ("IntersectionObserver" in window) {
      new IntersectionObserver((entries) => { visible = entries[0]?.isIntersecting ?? true; }, { threshold: 0.01 }).observe(canvas);
    }

    let t = 0;
    function renderFrame() {
      if (visible) {
        if (!reducedMotion) {
          t += 0.008;
          for (let i = 0; i < pos.count; i++) {
            const x = pos.getX(i);
            const z = pos.getZ(i);
            pos.setY(i, baseY[i] + Math.sin(t + x * 0.45 + z * 0.35) * 0.11);
          }
          pos.needsUpdate = true;
        }
        camera.position.x += (0.4 + pointerX * 1.5 - camera.position.x) * 0.04;
        camera.position.y += (3.6 - pointerY * 0.8 - camera.position.y) * 0.04;
        camera.lookAt(0, -0.35, 0);
        renderer.render(scene, camera);
      }
      if (!reducedMotion) requestAnimationFrame(renderFrame);
    }
    renderFrame();
  } catch {
    // Graceful CSS fallback
  }
}

initHeroTerrain();


// ==========================================================================
// HERO 1-BY-1 TYPEWRITER QUESTION SPOTLIGHT + BESPOKE PLATE CROSSFADE
// ==========================================================================
const SPOTLIGHT_META = [
  { img: "./assets/q1.jpg", png: "./assets/q1.png", topic: "01 · Cognitive Capability (25-Year Horizon)" },
  { img: "./assets/q2.jpg", png: "./assets/q2.png", topic: "02 · Economic Value & Labor Balance" },
  { img: "./assets/q3.jpg", png: "./assets/q3.png", topic: "03 · Alignment & Reliable Control" },
  { img: "./assets/q4.jpg", png: "./assets/q4.png", topic: "04 · 2040 Education & Career Prospects" },
  { img: "./assets/q5.jpg", png: "./assets/q5.png", topic: "05 · Societal Response to Automation" }
];

// Keep the JPG plates until Sara's transparent PNG cutouts are confirmed.
// To swap them in, set SPOTLIGHT_USE_PNG to true (the container is already frameless).
const SPOTLIGHT_USE_PNG = true;
SPOTLIGHT_META.forEach((m) => {
  if (SPOTLIGHT_USE_PNG) m.img = m.png;
  const warm = new Image();
  warm.src = m.img;
});

let activeSpot = 0;
let typeTimer = null;
let cycleTimer = null;
let imgSwapTimer = null;
let imgSwapToken = 0;
let typeToken = 0;
let spotPaused = false;
const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function swapSpotlightImage(imgEl, src) {
  if (!imgEl) return;
  const token = ++imgSwapToken;
  if (imgSwapTimer) {
    clearTimeout(imgSwapTimer);
    imgSwapTimer = null;
  }
  const current = imgEl.getAttribute("src") || "";
  const target = src.indexOf("./") === 0 ? src.slice(2) : src;
  if (current === src || current.endsWith(target)) {
    imgEl.classList.remove("is-fading");
    return;
  }
  const reduce = prefersReduced;
  if (reduce) {
    imgEl.src = src;
    imgEl.classList.remove("is-fading");
    return;
  }
  imgEl.classList.add("is-fading");
  imgSwapTimer = setTimeout(() => {
    if (token !== imgSwapToken) return;
    const apply = () => {
      if (token !== imgSwapToken) return;
      imgEl.src = src;
      imgEl.classList.remove("is-fading");
    };
    const pre = new Image();
    pre.onload = apply;
    pre.onerror = apply;
    pre.src = src;
    if (pre.complete) apply();
    imgSwapTimer = null;
  }, 160);
}

function renderSpotlight(idx, animateType = true) {
  activeSpot = idx;
  const q = QUESTIONS[idx] || QUESTIONS[0];
  const meta = SPOTLIGHT_META[idx] || SPOTLIGHT_META[0];

  const imgEl = document.getElementById("spotlightImg");
  const topicEl = document.getElementById("spotlightTopic");
  const counterEl = document.getElementById("spotlightCounter");
  const textEl = document.getElementById("spotlightText");
  const progEl = document.getElementById("spotlightProgress");

  if (counterEl) counterEl.textContent = q.num + " / 05";
  if (topicEl) topicEl.textContent = meta.topic;
  if (imgEl) imgEl.alt = "Editorial illustration for question " + q.num;

  document.querySelectorAll(".spotlight__dots .sp-pill").forEach((pill, i) => {
    const active = i === idx;
    pill.classList.toggle("is-active", active);
    pill.setAttribute("aria-selected", String(active));
  });

  swapSpotlightImage(imgEl, meta.img);

  const token = ++typeToken;
  if (typeTimer) {
    clearInterval(typeTimer);
    typeTimer = null;
  }
  if (!animateType || prefersReduced) {
    if (textEl) textEl.textContent = q.text;
    if (progEl) progEl.style.width = "100%";
  } else if (textEl) {
    textEl.textContent = "";
    if (progEl) progEl.style.width = "0%";
    let charIdx = 0;
    const total = q.text.length;
    typeTimer = setInterval(() => {
      if (token !== typeToken) {
        clearInterval(typeTimer);
        return;
      }
      charIdx += 2;
      textEl.textContent = q.text.slice(0, charIdx);
      if (progEl) progEl.style.width = Math.min(100, (charIdx / total) * 100) + "%";
      if (charIdx >= total) {
        textEl.textContent = q.text;
        clearInterval(typeTimer);
        typeTimer = null;
      }
    }, 24);
  }

  selectQuestion(idx, false);
}

function scheduleNextSpotlight() {
  if (cycleTimer) clearTimeout(cycleTimer);
  if (prefersReduced) return;
  cycleTimer = setTimeout(() => {
    if (!spotPaused) renderSpotlight((activeSpot + 1) % QUESTIONS.length, true);
    scheduleNextSpotlight();
  }, 8500);
}

const spotCard = document.getElementById("heroSpotlight");
const canHover = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
if (spotCard && canHover) {
  spotCard.addEventListener("mouseenter", () => { spotPaused = true; });
  spotCard.addEventListener("mouseleave", () => { spotPaused = false; });
}

document.querySelectorAll(".spotlight__dots .sp-pill").forEach((pill) => {
  pill.addEventListener("click", () => {
    renderSpotlight(Number(pill.dataset.q), true);
    scheduleNextSpotlight();
  });
});

// Start with Q01 fully typed on initial paint (zero blank frames!), then cycle smoothly
renderSpotlight(0, false);
scheduleNextSpotlight();

// MOBILE MENU TOGGLE
const navToggle = document.getElementById("navToggle");
const mobileMenu = document.getElementById("mobileMenu");
if (navToggle && mobileMenu) {
  const setMenu = (open) => {
    navToggle.setAttribute("aria-expanded", String(open));
    navToggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
    navToggle.classList.toggle("is-open", open);
    mobileMenu.hidden = !open;
    document.getElementById("siteHeader")?.classList.toggle("is-menu-open", open);
  };
  navToggle.addEventListener("click", () => setMenu(mobileMenu.hidden));
  mobileMenu.querySelectorAll("a").forEach((a) => a.addEventListener("click", () => setMenu(false)));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !mobileMenu.hidden) { setMenu(false); navToggle.focus(); } });
  document.addEventListener("click", (e) => {
    if (!mobileMenu.hidden && !mobileMenu.contains(e.target) && !navToggle.contains(e.target)) setMenu(false);
  });
  window.matchMedia("(min-width: 1081px)").addEventListener("change", (e) => { if (e.matches) setMenu(false); });
}

// ==========================================================================
// SECTION 06 — FULL-WIDTH TOPOGRAPHIC MESH BEHIND STEWARDSHIP CARDS
// Same Three.js module as the hero. Light grid, DPR capped, paused offscreen.
// ==========================================================================
async function initEcosystemTerrain() {
  const canvas = document.getElementById("ecosystemCanvas");
  const band = canvas?.closest(".ecosystem-mesh");
  if (!canvas || !band) return;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  try {
    const THREE = await threeModulePromise;
    const renderer = new THREE.WebGLRenderer({
      canvas,
      antialias: true,
      alpha: true,
      powerPreference: "low-power"
    });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0x000000, 0);

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0xECE8DF, 0.028);

    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    camera.position.set(0, 6.2, 11.2);
    camera.lookAt(0, -0.4, 0);

    // Single clean wireframe plane stretched across the full vertical axis of Section 06
    const geom = new THREE.PlaneGeometry(38, 28, 76, 44);
    geom.rotateX(-Math.PI * 0.46);
    const pos = geom.attributes.position;
    const baseY = new Float32Array(pos.count);

    for (let i = 0; i < pos.count; i++) {
      const x = pos.getX(i);
      const z = pos.getZ(i);
      const peak1 = 1.65 * Math.exp(-((x + 6.4) ** 2 + (z + 2.2) ** 2) / 14.0);
      const peak2 = 1.95 * Math.exp(-((x - 0.5) ** 2 + (z - 1.4) ** 2) / 12.0);
      const peak3 = 1.45 * Math.exp(-((x - 7.6) ** 2 + (z + 2.6) ** 2) / 13.5);
      const ridge = 0.36 * Math.sin(x * 0.38) * Math.cos(z * 0.44);
      baseY[i] = peak1 + peak2 + peak3 + ridge - 0.9;
      pos.setY(i, baseY[i]);
    }
    geom.computeVertexNormals();

    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x122620,
      wireframe: true,
      transparent: true,
      opacity: 0.46
    });
    scene.add(new THREE.Mesh(geom, wireMat));

    function resize() {
      const w = band.clientWidth || window.innerWidth;
      const h = band.clientHeight || 580;
      renderer.setSize(w, h, false);
      camera.aspect = w / Math.max(h, 1);
      camera.updateProjectionMatrix();
      renderer.render(scene, camera);
    }

    if ("ResizeObserver" in window) {
      new ResizeObserver(() => resize()).observe(band);
    } else {
      window.addEventListener("resize", resize, { passive: true });
    }
    resize();

    let visible = false;
    let raf = 0;
    let t = 0;

    function frame() {
      raf = 0;
      if (!visible || document.hidden) return;
      t += 0.007;
      for (let i = 0; i < pos.count; i++) {
        const x = pos.getX(i);
        const z = pos.getZ(i);
        pos.setY(i, baseY[i] + Math.sin(t + x * 0.38 + z * 0.42) * 0.09);
      }
      pos.needsUpdate = true;
      renderer.render(scene, camera);
      raf = requestAnimationFrame(frame);
    }

    function startLoop() {
      if (reducedMotion || raf || !visible || document.hidden) return;
      raf = requestAnimationFrame(frame);
    }

    function stopLoop() {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    }

    if ("IntersectionObserver" in window) {
      new IntersectionObserver((entries) => {
        visible = entries[0]?.isIntersecting ?? false;
        if (visible) {
          renderer.render(scene, camera);
          startLoop();
        } else {
          stopLoop();
        }
      }, { threshold: 0.01, rootMargin: "80px 0px" }).observe(band);
    } else {
      visible = true;
      renderer.render(scene, camera);
      startLoop();
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stopLoop();
      else startLoop();
    });

    canvas.dataset.webgl = "ready";
    canvas.dataset.vertices = String(pos.count);
  } catch {
    band.classList.add("is-fallback");
  }
}

initEcosystemTerrain();

// =========================================================================
// SECTION 03 THREE.JS TOPOGRAPHIC MESH (DIAGONAL 3/4 OBLIQUE ANGLE)
// =========================================================================
async function initProcessTerrain() {
  const canvas = document.getElementById("processCanvas");
  const band = canvas?.closest(".process-mesh");
  if (!canvas || !band) return;

  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  try {
    const THREE = await threeModulePromise;
    const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "high-performance" });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0x000000, 0);

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0xF6F4EE, 0.025);

    // Distinct three-quarter diagonal angle sweeping across five independent ridges
    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 110);
    camera.up.set(0, -1, 0);
    camera.position.set(-9.6, 5.8, 9.8);
    camera.lookAt(0.8, -0.5, -0.6);

    const geom = new THREE.PlaneGeometry(40, 30, 76, 48);
    geom.rotateX(-Math.PI * 0.46);
    const pos = geom.attributes.position;
    const baseY = new Float32Array(pos.count);

    for (let i = 0; i < pos.count; i++) {
      const x = pos.getX(i);
      const z = pos.getZ(i);
      const p1 = 1.45 * Math.exp(-((x + 8.5) ** 2 + (z - 3.0) ** 2) / 13.0);
      const p2 = 1.75 * Math.exp(-((x + 3.5) ** 2 + (z + 2.4) ** 2) / 12.5);
      const p3 = 1.95 * Math.exp(-((x - 1.5) ** 2 + (z - 1.8) ** 2) / 13.5);
      const p4 = 1.65 * Math.exp(-((x - 6.2) ** 2 + (z + 3.2) ** 2) / 12.5);
      const p5 = 1.40 * Math.exp(-((x - 10.2) ** 2 + (z - 2.6) ** 2) / 13.0);
      const ridge = 0.34 * Math.sin(x * 0.36 + z * 0.18) * Math.cos(z * 0.40);
      baseY[i] = p1 + p2 + p3 + p4 + p5 + ridge - 0.95;
      pos.setY(i, baseY[i]);
    }
    geom.computeVertexNormals();

    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x122620,
      wireframe: true,
      transparent: true,
      opacity: 0.46
    });
    scene.add(new THREE.Mesh(geom, wireMat));

    function resize() {
      const w = band.clientWidth || window.innerWidth;
      const h = band.clientHeight || 580;
      renderer.setSize(w, h, false);
      camera.aspect = w / Math.max(h, 1);
      camera.updateProjectionMatrix();
      renderer.render(scene, camera);
    }
    resize();
    window.addEventListener("resize", resize, { passive: true });
    if (window.ResizeObserver) {
      new ResizeObserver(resize).observe(band);
    }

    let rafId = 0;
    let visible = false;
    const clock = new THREE.Clock();

    function animate() {
      if (!visible || document.hidden || reducedMotion) {
        rafId = 0;
        return;
      }
      rafId = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();
      for (let i = 0; i < pos.count; i++) {
        const x = pos.getX(i);
        const z = pos.getZ(i);
        pos.setY(i, baseY[i] + Math.sin(t * 0.55 + x * 0.24 - z * 0.22) * 0.18);
      }
      pos.needsUpdate = true;
      camera.position.x = -9.6 + Math.sin(t * 0.16) * 0.55;
      camera.position.y = 5.8 + Math.cos(t * 0.19) * 0.18;
      camera.lookAt(0.8, -0.5, -0.6);
      renderer.render(scene, camera);
    }

    function startLoop() {
      if (!rafId && visible && !document.hidden && !reducedMotion) {
        rafId = requestAnimationFrame(animate);
      }
    }
    function stopLoop() {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    }

    if ("IntersectionObserver" in window) {
      new IntersectionObserver((entries) => {
        visible = Boolean(entries[0] && entries[0].isIntersecting);
        if (visible) {
          renderer.render(scene, camera);
          startLoop();
        } else {
          stopLoop();
        }
      }, { threshold: 0.01, rootMargin: "80px 0px" }).observe(band);
    } else {
      visible = true;
      renderer.render(scene, camera);
      startLoop();
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stopLoop();
      else startLoop();
    });

    canvas.dataset.webgl = "ready";
    canvas.dataset.vertices = String(pos.count);
  } catch {
    band.classList.add("is-fallback");
  }
}

initProcessTerrain();
