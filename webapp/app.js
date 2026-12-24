// CipherMind simple page: send the pasted challenge to the engine and show
// the answer, the status in plain words, and each method used, in order.
// All engine output is inserted with textContent, never as HTML.

// The whole script runs inside one function so its names stay private.
(function () {
  'use strict';

  function byId(id) {
    return document.getElementById(id);
  }

  const form = byId('ask');
  const input = byId('input');
  const flag = byId('flag');
  const wordlist = byId('wordlist');
  const solveBtn = byId('solve');
  const solveLabel = solveBtn.querySelector('.btn-label');
  const inputError = byId('input-error');
  const working = byId('working');
  const requestError = byId('request-error');
  const result = byId('result');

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

  // True while a request is running, so a second click does nothing.
  let busy = false;

  // ---- small helpers ----------------------------------------------

  function shorten(text) {
    if (text.length > PREVIEW_CHARS) {
      return `${text.slice(0, PREVIEW_CHARS)} …`;
    }
    return text;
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
    if (message) {
      input.setAttribute('aria-describedby', 'input-error');
    } else {
      input.removeAttribute('aria-describedby');
    }
  }

  function showRequestError(message) {
    requestError.textContent = message;
    requestError.hidden = !message;
  }

  // Create an element with an optional class and text.
  function makeElement(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  // ---- showing the result -----------------------------------------

  // One item of the trail. step.number is null for the "Your input" item.
  function makeStep(step) {
    let className = 'step';
    if (step.kind) {
      className += ` step-${step.kind}`;
    }
    const item = makeElement('li', className);
    item.style.setProperty('--i', step.index);

    const node = makeElement('span', 'node');
    node.setAttribute('aria-hidden', 'true');
    if (step.number !== null) {
      node.textContent = String(step.number);
    }
    item.append(node);

    const body = makeElement('div', 'step-body');
    const heading = makeElement('p', 'step-title', step.title);
    if (step.number !== null) {
      // Screen readers hear "Step 1: ..." because the number circle is hidden from them.
      heading.prepend(makeElement('span', 'visually-hidden', `Step ${step.number}: `));
    }
    body.append(heading);
    if (step.how) {
      body.append(makeElement('p', 'step-how', step.how));
    }
    if (step.output) {
      body.append(makeElement('pre', 'step-output', step.output));
    }
    item.append(body);
    return item;
  }

  function showStatus(data) {
    const status = data.status || 'unsolved';
    byId('status').dataset.status = status;
    byId('status-icon-path').setAttribute('d', ICONS[status] || ICONS.unsolved);
    byId('status-title').textContent = data.status_title || 'Not solved';
    byId('status-text').textContent = data.status_text || '';
  }

  function showAnswer(data) {
    const hasAnswer = Boolean(data.answer);
    byId('answer-block').hidden = !hasAnswer;
    byId('answer').textContent = hasAnswer ? data.answer : '';
    byId('copy-label').textContent = 'Copy';
  }

  // The trail starts with the user's input, then one item per step.
  function showSteps(data, original) {
    const steps = Array.isArray(data.steps) ? data.steps : [];
    const trail = byId('trail');
    trail.replaceChildren();
    if (steps.length) {
      trail.append(makeStep({ index: 0, number: null, title: 'Your input', output: shorten(original), kind: 'input' }));
      for (let i = 0; i < steps.length; i += 1) {
        trail.append(
          makeStep({
            index: i + 1,
            number: i + 1,
            title: steps[i].title,
            how: steps[i].how,
            output: steps[i].output,
            kind: i === steps.length - 1 ? 'last' : '',
          }),
        );
      }
    }
    byId('how-block').hidden = steps.length === 0;
  }

  function showNote(data) {
    byId('note').textContent = data.note || '';
    byId('note').hidden = !data.note;
  }

  // Show the result box, replay its animation, and move focus to it.
  function revealResult() {
    result.hidden = false;
    result.classList.remove('is-new');
    void result.offsetWidth; // reading the size makes the browser restart the animation
    result.classList.add('is-new');

    const title = byId('status-title');
    title.setAttribute('tabindex', '-1');
    title.focus({ preventScroll: true });
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    result.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  }

  function render(data, original) {
    showStatus(data);
    showAnswer(data);
    showSteps(data, original);
    showNote(data);
    revealResult();
  }

  // ---- talking to the server --------------------------------------

  // The parsed JSON body, or null if the body is not JSON.
  async function readJson(response) {
    try {
      return await response.json();
    } catch {
      return null;
    }
  }

  // Send the challenge and return the result. Throws an Error on failure.
  async function requestSolve(text) {
    const response = await fetch('/api/solve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        input: text,
        flag_prefix: flag.value.trim() || null,
        wordlist: wordlist.value.trim() || null,
      }),
    });
    const data = await readJson(response);
    if (!response.ok || !data || data.error) {
      if (data && data.error) {
        throw new Error(data.error);
      }
      throw new Error(`The server answered with error ${response.status}.`);
    }
    return data;
  }

  async function solve() {
    if (busy) {
      return;
    }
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
      const data = await requestSolve(text);
      render(data, text);
    } catch (error) {
      // fetch throws a TypeError when the server cannot be reached.
      if (error instanceof TypeError) {
        showRequestError('Could not reach CipherMind. Check that it is still running, then try again.');
      } else {
        showRequestError(error.message);
      }
    } finally {
      setBusy(false);
    }
  }

  // ---- buttons and keys -------------------------------------------

  function tryNextExample() {
    const example = EXAMPLES[exampleIndex % EXAMPLES.length];
    exampleIndex += 1;
    input.value = example.input;
    flag.value = example.flag;
    showInputError('');
    solve();
  }

  async function copyAnswer() {
    const text = byId('answer').textContent;
    try {
      await navigator.clipboard.writeText(text);
      byId('copy-label').textContent = 'Copied';
    } catch {
      // Without clipboard access, select the answer so the user can copy it.
      const range = document.createRange();
      range.selectNodeContents(byId('answer'));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      byId('copy-label').textContent = 'Selected, press Ctrl+C';
    }
    setTimeout(function () {
      byId('copy-label').textContent = 'Copy';
    }, 2000);
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    solve();
  });

  // Ctrl+Enter (or Cmd+Enter on a Mac) also solves.
  input.addEventListener('keydown', function (event) {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      solve();
    }
  });

  // Hide the "paste a challenge" error as soon as the user types something.
  input.addEventListener('input', function () {
    if (!inputError.hidden && input.value.trim()) {
      showInputError('');
    }
  });

  byId('example').addEventListener('click', tryNextExample);
  byId('copy').addEventListener('click', copyAnswer);
})();
