/* ==========================================================================
   CyberNews — Top 05 Technical Security Digest
   Static client app: Today's Top 5, Archive, Local Bookmarks, Theme Toggle
   ========================================================================== */

(function () {
  "use strict";

  const STORAGE_BOOKMARKS = "cybernews-bookmarks-v1";
  const STORAGE_THEME = "cybernews-theme";

  const mainEl = document.getElementById("main-content");
  const navTodayBtn = document.getElementById("nav-today");
  const navArchiveBtn = document.getElementById("nav-archive");
  const navSavedBtn = document.getElementById("nav-saved");
  const savedCountEl = document.getElementById("saved-count");
  const themeToggleBtn = document.getElementById("theme-toggle");
  const brandLink = document.getElementById("brand-link");
  const toastEl = document.getElementById("toast");

  const state = {
    view: "today", // "today" | "edition" | "archive" | "saved"
    activeEditionDate: null,
    latestEdition: null,
    index: null,
    editionCache: new Map(),
    bookmarks: loadBookmarks(),
    toastTimer: null,
  };

  /* Storage helpers
     ---------------------------------------------------------------------- */
  function loadBookmarks() {
    try {
      const raw = localStorage.getItem(STORAGE_BOOKMARKS);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveBookmarks() {
    try {
      localStorage.setItem(STORAGE_BOOKMARKS, JSON.stringify(state.bookmarks));
    } catch {
      // Ignore quota / privacy mode errors
    }
    updateSavedBadge();
  }

  function isBookmarked(url) {
    return state.bookmarks.some((item) => item.url === url);
  }

  function toggleBookmark(article, editionDate) {
    const idx = state.bookmarks.findIndex((item) => item.url === article.url);
    if (idx >= 0) {
      state.bookmarks.splice(idx, 1);
      saveBookmarks();
      showToast("Removed from Saved");
      return false;
    }
    state.bookmarks.unshift({
      title: article.title,
      url: article.url,
      source: article.source,
      publishedAt: article.publishedAt,
      summary: article.summary,
      tags: article.tags || [],
      reason: article.reason || "",
      readingMinutes: article.readingMinutes || 5,
      editionDate: editionDate || "",
      savedAt: new Date().toISOString(),
    });
    saveBookmarks();
    showToast("Saved to reading list");
    return true;
  }

  function updateSavedBadge() {
    const count = state.bookmarks.length;
    if (count > 0) {
      savedCountEl.textContent = String(count);
      savedCountEl.hidden = false;
    } else {
      savedCountEl.hidden = true;
    }
  }

  /* UI helpers
     ---------------------------------------------------------------------- */
  function showToast(message) {
    clearTimeout(state.toastTimer);
    toastEl.textContent = message;
    toastEl.hidden = false;
    state.toastTimer = setTimeout(() => {
      toastEl.hidden = true;
    }, 2000);
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(isoOrDate, opts) {
    if (!isoOrDate) return "";
    const normalized = isoOrDate.length === 10 ? `${isoOrDate}T00:00:00Z` : isoOrDate;
    const date = new Date(normalized);
    if (Number.isNaN(date.getTime())) return isoOrDate;
    return date.toLocaleDateString(
      "en-US",
      opts || { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }
    );
  }

  function safeUrl(url) {
    try {
      const parsed = new URL(url, window.location.origin);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.href;
      }
    } catch {
      // fall through
    }
    return "#";
  }

  function setActiveNav(view) {
    const activeKey = view === "edition" ? "archive" : view;
    [
      [navTodayBtn, "today"],
      [navArchiveBtn, "archive"],
      [navSavedBtn, "saved"],
    ].forEach(([btn, key]) => {
      btn.classList.toggle("is-active", key === activeKey);
      if (key === activeKey) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
  }

  /* Data loading
     ---------------------------------------------------------------------- */
  async function fetchJson(path) {
    const res = await fetch(path, { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status} loading ${path}`);
    return res.json();
  }

  async function ensureLatest() {
    if (!state.latestEdition) {
      const data = await fetchJson("data/latest.json");
      state.latestEdition = data;
      state.editionCache.set(data.date, data);
    }
    return state.latestEdition;
  }

  async function ensureIndex() {
    if (!state.index) {
      state.index = await fetchJson("data/index.json");
    }
    return state.index;
  }

  async function loadEdition(dateStr) {
    if (state.editionCache.has(dateStr)) {
      return state.editionCache.get(dateStr);
    }
    const data = await fetchJson(`data/editions/${encodeURIComponent(dateStr)}.json`);
    state.editionCache.set(dateStr, data);
    return data;
  }

  /* Rendering
     ---------------------------------------------------------------------- */
  function bookmarkIconSvg() {
    return (
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" ' +
      'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z"></path>' +
      "</svg>"
    );
  }

  function formatRichText(value) {
    // Escape all HTML first, then render inline `code` spans safely
    return escapeHtml(value).replace(/`([^`]+)`/g, '<code class="inline-code">$1</code>');
  }

  function renderArticleItem(article, rankLabel, editionDate) {
    const saved = isBookmarked(article.url);
    const primaryTag = Array.isArray(article.tags) && article.tags.length ? article.tags[0] : "";
    const url = safeUrl(article.url);
    const pubDate = formatDate(article.publishedAt, { month: "short", day: "numeric", timeZone: "UTC" });
    const mins = article.readingMinutes ? `${article.readingMinutes} min` : "";
    const hasBrief = Boolean(article.attackFlow || (Array.isArray(article.detection) && article.detection.length));
    const briefId = `brief-${escapeHtml(rankLabel)}`;

    return `
      <li class="article-item">
        <span class="article-rank" aria-hidden="true">${escapeHtml(rankLabel)}</span>
        <article class="article-body">
          <div class="article-meta">
            <span class="meta-source">${escapeHtml(article.source)}</span>
            ${pubDate ? `<span class="meta-sep" aria-hidden="true">·</span><span>${escapeHtml(pubDate)}</span>` : ""}
            ${mins ? `<span class="meta-sep" aria-hidden="true">·</span><span>${escapeHtml(mins)}</span>` : ""}
            ${primaryTag ? `<span class="meta-sep" aria-hidden="true">·</span><span class="meta-tag">${escapeHtml(primaryTag)}</span>` : ""}
          </div>
          <h2 class="article-headline">
            <a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">
              ${escapeHtml(article.title)}<span class="external-arrow" aria-hidden="true">↗</span>
            </a>
          </h2>
          ${article.summary ? `<p class="article-summary">${escapeHtml(article.summary)}</p>` : ""}
          <div class="article-footer-row">
            ${article.reason ? `<p class="article-reason">${escapeHtml(article.reason)}</p>` : "<span></span>"}
            ${
              hasBrief
                ? `<button
                    type="button"
                    class="brief-toggle"
                    data-action="toggle-brief"
                    aria-expanded="false"
                    aria-controls="${briefId}"
                  >
                    <span class="brief-toggle-label">Attack &amp; detection</span>
                    <span class="brief-chevron" aria-hidden="true">▾</span>
                  </button>`
                : ""
            }
          </div>
          ${
            hasBrief
              ? `<div class="article-brief" id="${briefId}" hidden>
                  ${
                    article.summary
                      ? `<div class="brief-section">
                          <h3 class="brief-heading">Summary</h3>
                          <p class="brief-text">${formatRichText(article.summary)}</p>
                        </div>`
                      : ""
                  }
                  ${
                    article.attackFlow
                      ? `<div class="brief-section">
                          <h3 class="brief-heading">How the attack happens</h3>
                          <p class="brief-text">${formatRichText(article.attackFlow)}</p>
                        </div>`
                      : ""
                  }
                  ${
                    Array.isArray(article.detection) && article.detection.length
                      ? `<div class="brief-section">
                          <h3 class="brief-heading">How to detect</h3>
                          <ul class="brief-list">
                            ${article.detection.map((tip) => `<li>${formatRichText(tip)}</li>`).join("")}
                          </ul>
                        </div>`
                      : ""
                  }
                </div>`
              : ""
          }
        </article>
        <button
          type="button"
          class="bookmark-btn${saved ? " is-saved" : ""}"
          data-action="bookmark"
          data-url="${escapeHtml(article.url)}"
          data-edition="${escapeHtml(editionDate || "")}"
          aria-label="${saved ? "Remove bookmark" : "Save article"}"
          aria-pressed="${saved ? "true" : "false"}"
          title="${saved ? "Remove from Saved" : "Save for later"}"
        >
          ${bookmarkIconSvg()}
        </button>
      </li>
    `;
  }

  function renderEditionView(edition, isArchiveEdition) {
    const articles = Array.isArray(edition.articles) ? edition.articles : [];
    const formattedDate = formatDate(edition.date);
    const title = isArchiveEdition ? formattedDate : "Today’s Five";
    const metaParts = [];
    if (edition.scannedCount) metaParts.push(`Selected from ${edition.scannedCount} articles`);
    if (edition.sourcesSucceeded) metaParts.push(`${edition.sourcesSucceeded} research feeds`);

    mainEl.innerHTML = `
      <section class="view-fade" aria-label="${escapeHtml(title)}">
        <header class="edition-header">
          ${isArchiveEdition ? `<button type="button" class="back-link" data-action="go-archive">← All editions</button>` : ""}
          <div class="edition-title-row">
            <h1 class="edition-title">${escapeHtml(title)}</h1>
            ${!isArchiveEdition ? `<time class="edition-date" datetime="${escapeHtml(edition.date)}">${escapeHtml(formattedDate)}</time>` : ""}
          </div>
          <p class="edition-meta">${escapeHtml(metaParts.join(" · ") || "Technical vulnerability research, exploits & malware")}</p>
        </header>

        <ol class="article-list">
          ${articles
            .map((article, idx) =>
              renderArticleItem(article, String(idx + 1).padStart(2, "0"), edition.date)
            )
            .join("")}
        </ol>
      </section>
    `;

    // Keep lookup map of rendered articles for bookmark toggles
    state.currentArticles = new Map(articles.map((a) => [a.url, { article: a, editionDate: edition.date }]));
  }

  function renderArchiveView(indexData) {
    const editions = Array.isArray(indexData.editions) ? indexData.editions : [];

    if (!editions.length) {
      mainEl.innerHTML = `
        <section class="view-fade empty-state">
          <strong>No archived editions yet</strong>
          Past daily snapshots will appear here automatically.
        </section>
      `;
      return;
    }

    mainEl.innerHTML = `
      <section class="view-fade" aria-label="Past editions">
        <header class="edition-header">
          <div class="edition-title-row">
            <h1 class="edition-title">Archive</h1>
            <span class="edition-date">${editions.length} ${editions.length === 1 ? "edition" : "editions"}</span>
          </div>
          <p class="edition-meta">Immutable daily snapshots of the Top 5 technical reads.</p>
        </header>

        <ul class="archive-list">
          ${editions
            .map(
              (ed) => `
            <li class="archive-item">
              <button type="button" class="archive-btn" data-action="open-edition" data-date="${escapeHtml(ed.date)}">
                <time class="archive-date" datetime="${escapeHtml(ed.date)}">${escapeHtml(formatDate(ed.date, { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }))}</time>
                <div>
                  <span class="archive-lead">${escapeHtml(ed.leadTitle || "Top 5 Cybersecurity Edition")}</span>
                  <span class="archive-sub">${escapeHtml(ed.leadSource || "Curated")}${ed.scannedCount ? ` · ${ed.scannedCount} scanned` : ""}</span>
                </div>
                <span class="archive-arrow" aria-hidden="true">→</span>
              </button>
            </li>
          `
            )
            .join("")}
        </ul>
      </section>
    `;
  }

  function renderSavedView() {
    const items = state.bookmarks;

    if (!items.length) {
      mainEl.innerHTML = `
        <section class="view-fade" aria-label="Saved articles">
          <header class="edition-header">
            <h1 class="edition-title">Saved</h1>
            <p class="edition-meta">Your local reading list, stored privately in this browser.</p>
          </header>
          <div class="empty-state">
            <strong>Nothing saved yet</strong>
            Tap the bookmark icon on any article to keep it here for deeper reading.
            <div>
              <button type="button" class="empty-action" data-action="go-today">Browse Today’s Five →</button>
            </div>
          </div>
        </section>
      `;
      state.currentArticles = new Map();
      return;
    }

    mainEl.innerHTML = `
      <section class="view-fade" aria-label="Saved articles">
        <header class="edition-header">
          <div class="edition-title-row">
            <h1 class="edition-title">Saved</h1>
            <span class="edition-date">${items.length} ${items.length === 1 ? "article" : "articles"}</span>
          </div>
          <div class="edition-meta-actions">
            <p class="edition-meta">Stored locally in your browser. No account required.</p>
            <button type="button" class="clear-saved-btn" id="clear-saved-btn" data-action="clear-saved">Clear all</button>
          </div>
        </header>

        <ol class="article-list">
          ${items
            .map((article, idx) =>
              renderArticleItem(article, String(idx + 1).padStart(2, "0"), article.editionDate)
            )
            .join("")}
        </ol>
      </section>
    `;

    state.currentArticles = new Map(items.map((a) => [a.url, { article: a, editionDate: a.editionDate }]));
  }

  function renderError(message) {
    mainEl.innerHTML = `
      <section class="view-fade empty-state" role="alert">
        <strong>Couldn’t load this edition</strong>
        ${escapeHtml(message)}
        <div>
          <button type="button" class="empty-action" data-action="go-today">Return to Today’s Five →</button>
        </div>
      </section>
    `;
  }

  /* Navigation & routing
     ---------------------------------------------------------------------- */
  async function navigate(view, editionDate = null, updateHash = true) {
    state.view = view;
    state.activeEditionDate = editionDate;
    setActiveNav(view);

    if (updateHash) {
      if (view === "today") history.replaceState(null, "", "#today");
      else if (view === "archive") history.replaceState(null, "", "#archive");
      else if (view === "saved") history.replaceState(null, "", "#saved");
      else if (view === "edition" && editionDate) {
        history.replaceState(null, "", `#edition/${editionDate}`);
      }
    }

    try {
      if (view === "today") {
        const latest = await ensureLatest();
        renderEditionView(latest, false);
      } else if (view === "edition" && editionDate) {
        const ed = await loadEdition(editionDate);
        renderEditionView(ed, true);
      } else if (view === "archive") {
        const idx = await ensureIndex();
        renderArchiveView(idx);
      } else if (view === "saved") {
        renderSavedView();
      }
    } catch (err) {
      renderError(err instanceof Error ? err.message : "Please try again shortly.");
    }
  }

  function handleHash() {
    const hash = window.location.hash.replace(/^#/, "");
    if (hash === "archive") return navigate("archive", null, false);
    if (hash === "saved") return navigate("saved", null, false);
    if (hash.startsWith("edition/")) {
      const dateStr = hash.slice("edition/".length);
      if (/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
        return navigate("edition", dateStr, false);
      }
    }
    return navigate("today", null, false);
  }

  /* Theme toggle
     ---------------------------------------------------------------------- */
  function toggleTheme() {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem(STORAGE_THEME, next);
    } catch {
      // ignore
    }
  }

  /* Event bindings
     ---------------------------------------------------------------------- */
  brandLink.addEventListener("click", (e) => {
    e.preventDefault();
    navigate("today");
  });

  navTodayBtn.addEventListener("click", () => navigate("today"));
  navArchiveBtn.addEventListener("click", () => navigate("archive"));
  navSavedBtn.addEventListener("click", () => navigate("saved"));
  themeToggleBtn.addEventListener("click", toggleTheme);

  mainEl.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-action");

    if (action === "bookmark") {
      const url = btn.getAttribute("data-url");
      const entry = state.currentArticles && state.currentArticles.get(url);
      if (!entry) return;
      const nowSaved = toggleBookmark(entry.article, entry.editionDate);
      if (state.view === "saved") {
        renderSavedView();
      } else {
        btn.classList.toggle("is-saved", nowSaved);
        btn.setAttribute("aria-pressed", nowSaved ? "true" : "false");
        btn.setAttribute("aria-label", nowSaved ? "Remove bookmark" : "Save article");
        btn.setAttribute("title", nowSaved ? "Remove from Saved" : "Save for later");
      }
    } else if (action === "toggle-brief") {
      const targetId = btn.getAttribute("aria-controls");
      const panel = targetId ? document.getElementById(targetId) : null;
      if (!panel) return;
      const expanded = btn.getAttribute("aria-expanded") === "true";
      const next = !expanded;
      btn.setAttribute("aria-expanded", next ? "true" : "false");
      btn.classList.toggle("is-expanded", next);
      panel.hidden = !next;
      const label = btn.querySelector(".brief-toggle-label");
      if (label) {
        label.textContent = next ? "Hide brief" : "Attack & detection";
      }
    } else if (action === "open-edition") {
      const dateStr = btn.getAttribute("data-date");
      if (dateStr) {
        navigate("edition", dateStr);
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    } else if (action === "go-archive") {
      navigate("archive");
    } else if (action === "go-today") {
      navigate("today");
    } else if (action === "clear-saved") {
      state.bookmarks = [];
      saveBookmarks();
      renderSavedView();
      showToast("Reading list cleared");
    }
  });

  window.addEventListener("hashchange", handleHash);

  /* Boot
     ---------------------------------------------------------------------- */
  updateSavedBadge();
  handleHash();
})();
