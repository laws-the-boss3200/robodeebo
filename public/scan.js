// Public link scanner: paste a link, show the verdict, checks and reasons.
// No innerHTML: every value from the server or the user goes in as text.
(function () {
  'use strict';

  var form = document.querySelector('[data-scan-form]');
  var input = document.querySelector('[data-scan-input]');
  var button = document.querySelector('[data-scan-button]');
  var hint = document.querySelector('[data-scan-hint]');
  var errorBox = document.querySelector('[data-scan-error]');
  var progress = document.querySelector('[data-scan-progress]');
  var elapsedEl = document.querySelector('[data-scan-elapsed]');
  var card = document.querySelector('[data-verdict-card]');
  var tickerBox = document.querySelector('[data-scan-ticker]');
  var tickerSummary = document.querySelector('[data-ticker-summary]');
  var DEFAULT_HINT = 'Free. No account. Nothing you scan is stored with your identity.';
  var busy = false;
  var timer = null;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function showError(message) {
    if (!errorBox) return;
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    if (!errorBox) return;
    errorBox.textContent = '';
    errorBox.hidden = true;
  }

  function looksLikeBareDomain(value) {
    return /^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?([/?#].*)?$/i.test(value);
  }

  function updateHint() {
    if (!hint || !input) return;
    var value = input.value.trim();
    if (value && looksLikeBareDomain(value)) {
      hint.textContent = 'Will check https://' + value;
    } else {
      hint.textContent = DEFAULT_HINT;
    }
  }

  function setBusy(state) {
    busy = state;
    if (button) {
      button.disabled = state;
      button.textContent = state ? 'Scanning…' : 'Scan it';
    }
    if (progress) progress.hidden = !state;
    if (elapsedEl) elapsedEl.textContent = '0.0s';
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    if (state) {
      var started = Date.now();
      timer = setInterval(function () {
        if (elapsedEl) elapsedEl.textContent = ((Date.now() - started) / 1000).toFixed(1) + 's';
      }, 100);
    }
  }

  function verdictLabel(verdict) {
    if (verdict === 'safe') return 'Safe';
    if (verdict === 'avoid') return 'Avoid';
    return 'Caution';
  }

  function verdictClass(verdict) {
    if (verdict === 'safe') return 'chip chip-safe';
    if (verdict === 'avoid') return 'chip chip-avoid';
    return 'chip chip-caution';
  }

  function stateLabel(state) {
    if (state === 'pass') return 'PASS';
    if (state === 'warn') return 'WARN';
    if (state === 'fail') return 'FAIL';
    return 'UNKNOWN';
  }

  function renderResult(data) {
    if (!card) return;
    card.textContent = '';
    card.hidden = false;

    var head = el('div', 'verdict-head');
    head.appendChild(el('span', verdictClass(data.verdict), verdictLabel(data.verdict)));
    if (typeof data.elapsedMs === 'number') {
      var seconds = (data.elapsedMs / 1000).toFixed(1) + 's';
      head.appendChild(el('span', 'verdict-time', data.cached ? 'Cached · checked in ' + seconds : 'Checked in ' + seconds));
    }
    card.appendChild(head);

    var destLine = el('p', 'verdict-dest');
    destLine.appendChild(el('span', 'verdict-dest-label', 'Real destination'));
    destLine.appendChild(el('span', 'mono verdict-url', data.destination || data.input || ''));
    card.appendChild(destLine);

    var flags = Array.isArray(data.redFlags) ? data.redFlags : [];
    if (flags.length > 0) {
      card.appendChild(el('h3', 'verdict-sub', 'Red flags'));
      var flagList = el('ul', 'flag-list');
      flags.forEach(function (flag) {
        flagList.appendChild(el('li', '', String(flag)));
      });
      card.appendChild(flagList);
    } else if (data.verdict === 'safe') {
      card.appendChild(el('p', 'verdict-clean', 'No red flags found.'));
    }

    var notes = Array.isArray(data.notes) ? data.notes : [];
    if (notes.length > 0) {
      card.appendChild(el('h3', 'verdict-sub', 'Could not check'));
      var noteList = el('ul', 'note-list');
      notes.forEach(function (note) {
        noteList.appendChild(el('li', '', String(note)));
      });
      card.appendChild(noteList);
    }

    var checks = Array.isArray(data.checks) ? data.checks : [];
    if (checks.length > 0) {
      card.appendChild(el('h3', 'verdict-sub', 'Checks'));
      var list = el('ul', 'check-list');
      checks.forEach(function (c) {
        var row = el('li', 'check-row');
        row.appendChild(el('span', 'mono check-state check-state-' + String(c.state), stateLabel(c.state)));
        var body = el('div', 'check-body');
        body.appendChild(el('strong', '', String(c.label)));
        body.appendChild(el('span', 'check-detail', String(c.detail || '')));
        row.appendChild(body);
        list.appendChild(row);
      });
      card.appendChild(list);
    }

    if (data.confidence) card.appendChild(el('p', 'verdict-confidence', String(data.confidence)));

    var again = el('button', 'btn btn-secondary verdict-again', 'Scan another link');
    again.type = 'button';
    again.addEventListener('click', function () {
      if (!input) return;
      card.hidden = true;
      card.textContent = '';
      input.value = '';
      clearError();
      updateHint();
      input.focus();
    });
    card.appendChild(again);
  }

  function renderTicker(data) {
    if (!tickerBox) return;
    tickerBox.textContent = '';
    var total = typeof data.total === 'number' ? data.total : 0;
    var counts = data.counts || { safe: 0, caution: 0, avoid: 0 };
    if (tickerSummary) {
      tickerSummary.textContent = total > 0
        ? total + ' scan' + (total === 1 ? '' : 's') + ' on this server: ' + (counts.safe || 0) + ' safe, ' + (counts.caution || 0) + ' caution, ' + (counts.avoid || 0) + ' avoid.'
        : 'No public scans on this server yet.';
    }
    var recent = Array.isArray(data.recent) ? data.recent : [];
    if (recent.length === 0) {
      tickerBox.appendChild(el('span', 'ticker-empty', 'Verdicts will show here as links are scanned.'));
      return;
    }
    recent.forEach(function (v) {
      tickerBox.appendChild(el('span', verdictClass(v) + ' ticker-chip', verdictLabel(v)));
    });
  }

  function loadFeed() {
    if (!tickerBox) return;
    fetch('/api/scan', { headers: { accept: 'application/json' }, cache: 'no-store' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(renderTicker)
      .catch(function () {
        if (tickerSummary) tickerSummary.textContent = 'Counts are unavailable right now.';
      });
  }

  function scan(value) {
    clearError();
    if (card) {
      card.hidden = true;
      card.textContent = '';
    }
    setBusy(true);
    fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ url: value }),
    })
      .then(function (res) {
        return res.json().catch(function () {
          return {};
        }).then(function (body) {
          return { res: res, body: body };
        });
      })
      .then(function (out) {
        setBusy(false);
        if (!out.res.ok || !out.body.ok) {
          showError(out.body.error || 'The scan failed (' + out.res.status + '). Try again in a moment.');
          return;
        }
        renderResult(out.body);
        if (!out.body.cached) loadFeed();
      })
      .catch(function () {
        setBusy(false);
        showError('Could not reach the scanner. Check your connection and try again.');
      });
  }

  if (form && input) {
    input.addEventListener('input', function () {
      updateHint();
      if (errorBox && !errorBox.hidden) clearError();
    });
    input.addEventListener('paste', function () {
      setTimeout(updateHint, 0);
    });
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (busy) return;
      var value = input.value.trim();
      if (!value) {
        showError('Paste a link first.');
        input.focus();
        return;
      }
      scan(value);
    });
  }

  if (tickerBox) loadFeed();
})();
