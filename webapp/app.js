// CipherMind simple page: send the pasted challenge to the engine and show
// the answer, the status in plain words, and each method used, in order.
// All engine output is inserted with textContent, never as HTML.

(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const form = $('ask');
  const input = $('input');
  const flag = $('flag');
  const wordlist = $('wordlist');
  const solveBtn = $('solve');
  const solveLabel = solveBtn.querySelector('.btn-label');
  const inputError = $('input-error');
  const working = $('working');
  const requestError = $('request-error');
  const result = $('result');

  const PREVIEW_CHARS = 240;

  // Sample challenges with known answers (same as the demo files).
  const EXAMPLES = [
    { input: '5545645465336b3062444e6c4e563877633139774d48457a66513d3d', flag: '' },
    { input: 'JAM{jpwoly_alza_mshn}', flag: '' },
    { input: '28313f101d16193a12050a0e053a0907041005111c131104', flag: '' },
    { input: 'XGU{xrksvi_gvhg_uozt}', flag: '' },
    { input: '.... . .-.. .-.. --- / .-- --- .-. .-.. -..', flag: '' },
  ];
  let exampleIndex = 0;

  // Status icons: a circle with a check, an exclamation mark, or a cross.
  const CIRCLE = 'M11 1.75a9.25 9.25 0 1 1 0 18.5 9.25 9.25 0 0 1 0-18.5Z';
  const ICONS = {
    verified: `${CIRCLE} M6.75 11.25l2.75 2.75 5.75-5.75`,
    partial: `${CIRCLE} M11 6.5v5.25 M11 15.25v.01`,
    unsolved: `${CIRCLE} M7.75 7.75l6.5 6.5 M14.25 7.75l-6.5 6.5`,
  };

  let busy = false;

  function shorten(text) {
    return text.length > PREVIEW_CHARS ? `${text.slice(0, PREVIEW_CHARS)} …` : text;
  }

  function setBusy(state) {
    busy = state;
    solveBtn.disabled = state;
    solveBtn.setAttribute('aria-busy', String(state));
    solveLabel.textContent = state ? 'Solving…' : 'Solve';
    working.hidden = !state;
  }

  function showInputError(message) {
    inputError.textContent = message;
    inputError.hidden = !message;
    input.setAttribute('aria-invalid', message ? 'true' : 'false');
    if (message) input.setAttribute('aria-describedby', 'input-error');
    else input.removeAttribute('aria-describedby');
  }

  function showRequestError(message) {
    requestError.textContent = message;
    requestError.hidden = !message;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function step({ index, number, title, how, output, kind }) {
    const li = el('li', `step${kind ? ` step-${kind}` : ''}`);
    li.style.setProperty('--i', index);

    const node = el('span', 'node');
    node.setAttribute('aria-hidden', 'true');
    if (number !== null) node.textContent = String(number);
    li.append(node);

    const body = el('div', 'step-body');
    const heading = el('p', 'step-title', title);
    if (number !== null) {
      const sr = el('span', 'visually-hidden', `Step ${number}: `);
      heading.prepend(sr);
    }
    body.append(heading);
    if (how) body.append(el('p', 'step-how', how));
    if (output) body.append(el('pre', 'step-output', output));
    li.append(body);
    return li;
  }

  function render(data, original) {
    const status = data.status || 'unsolved';

    $('status').dataset.status = status;
    $('status-icon-path').setAttribute('d', ICONS[status] || ICONS.unsolved);
    $('status-title').textContent = data.status_title || 'Not solved';
    $('status-text').textContent = data.status_text || '';

    const hasAnswer = Boolean(data.answer);
    $('answer-block').hidden = !hasAnswer;
    $('answer').textContent = hasAnswer ? data.answer : '';
    $('copy-label').textContent = 'Copy';

    const steps = Array.isArray(data.steps) ? data.steps : [];
    const trail = $('trail');
    trail.replaceChildren();
    if (steps.length) {
      trail.append(step({ index: 0, number: null, title: 'Your input', output: shorten(original), kind: 'input' }));
      steps.forEach((s, i) => {
        trail.append(
          step({
            index: i + 1,
            number: i + 1,
            title: s.title,
            how: s.how,
            output: s.output,
            kind: i === steps.length - 1 ? 'last' : '',
          }),
        );
      });
    }
    $('how-block').hidden = steps.length === 0;

    $('note').textContent = data.note || '';
    $('note').hidden = !data.note;

    result.hidden = false;
    result.classList.remove('is-new');
    void result.offsetWidth; // restart the trail animation
    result.classList.add('is-new');

    const title = $('status-title');
    title.setAttribute('tabindex', '-1');
    title.focus({ preventScroll: true });
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    result.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  }

  async function solve() {
    if (busy) return;
    const text = input.value.trim();
    showRequestError('');
    if (!text) {
      showInputError('Paste a challenge first.');
      input.focus();
      return;
    }
    showInputError('');
    result.hidden = true; // never show an old answer under a new challenge
    setBusy(true);

    try {
      const response = await fetch('/api/solve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          input: text,
          flag_prefix: flag.value.trim() || null,
          wordlist: wordlist.value.trim() || null,
        }),
      });
      const data = await response.json().catch(() => null);
      if (!response.ok || !data || data.error) {
        throw new Error((data && data.error) || `The server answered with error ${response.status}.`);
      }
      render(data, text);
    } catch (error) {
      const offline = error instanceof TypeError;
      showRequestError(
        offline
          ? 'Could not reach CipherMind. Check that it is still running, then try again.'
          : error.message,
      );
    } finally {
      setBusy(false);
    }
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    solve();
  });

  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      solve();
    }
  });

  input.addEventListener('input', () => {
    if (!inputError.hidden && input.value.trim()) showInputError('');
  });

  $('example').addEventListener('click', () => {
    const example = EXAMPLES[exampleIndex % EXAMPLES.length];
    exampleIndex += 1;
    input.value = example.input;
    flag.value = example.flag;
    showInputError('');
    solve();
  });

  $('copy').addEventListener('click', async () => {
    const text = $('answer').textContent;
    try {
      await navigator.clipboard.writeText(text);
      $('copy-label').textContent = 'Copied';
    } catch {
      const range = document.createRange();
      range.selectNodeContents($('answer'));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      $('copy-label').textContent = 'Selected, press Ctrl+C';
    }
    setTimeout(() => {
      $('copy-label').textContent = 'Copy';
    }, 2000);
  });

})();
