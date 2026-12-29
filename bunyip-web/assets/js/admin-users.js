// Keyboard affordances for the admin users list: arrow-key
// navigation inside a [data-segmented] radiogroup and Space-key activation of a
// [data-sort-header] column header, plus focus restoration across htmx swaps
// so a keyboard user does not land back at the top of the page after every
// status/filter/sort change.
//
// extracted from the USERS_FILTER_JS inline <script> constant in
// handlers::admin so script-src can be 'self' with no 'unsafe-inline'.
(function () {
  // Keep the last-activated control's href in memory, keyed by role. htmx
  // swaps `#users-panel` outerHTML, so the clicked DOM node is gone by the
  // time the new one arrives: identity is by href (which both halves of the
  // old and new panel share), NOT by element reference.
  var pendingFocus = null;

  function remember(el) {
    if (!el) return;
    var href = el.getAttribute('href');
    if (href) pendingFocus = href;
  }

  // SPEC-11.38.9, SPEC-11.38.10
  document.addEventListener('keydown', function (e) {
    var el = e.target;
    if (!el || !el.closest) return;
    var group = el.closest('[data-segmented]');
    if (group && el.getAttribute('role') === 'radio') {
      var radios = Array.prototype.slice.call(group.querySelectorAll('[role=radio]'));
      var i = radios.indexOf(el);
      var n = null;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') n = radios[(i + 1) % radios.length];
      else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') n = radios[(i - 1 + radios.length) % radios.length];
      if (n) {
        e.preventDefault();
        n.focus();
        remember(n);
        n.click();
      }
      return;
    }
    if (e.key === ' ' && el.matches && el.matches('[data-sort-header]')) {
      e.preventDefault();
      remember(el);
      el.click();
    }
  });

  // Mouse / Enter activations: the browser does the activation, we just note
  // which control fired so the post-swap handler can restore focus.
  document.addEventListener('click', function (e) {
    var el = e.target.closest && e.target.closest(
      '[data-segmented] [role=radio], [data-sort-header]'
    );
    if (el) remember(el);
  });

  // After htmx replaces #users-panel, the previously-focused element is gone.
  // Find its replacement by href and move focus there so keyboard users stay
  // on the control they just activated instead of being dropped at page top.
  document.body.addEventListener('htmx:afterSwap', function (e) {
    var target = e.detail && e.detail.target;
    if (!target || target.id !== 'users-panel') return;
    if (!pendingFocus) return;
    var href = pendingFocus;
    pendingFocus = null;
    var selector = '[data-segmented] [role=radio][href="' + href.replace(/"/g, '\\"') +
      '"], [data-sort-header][href="' + href.replace(/"/g, '\\"') + '"]';
    var next = document.querySelector(selector);
    if (next) next.focus();
  });
})();
