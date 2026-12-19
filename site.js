(function () {
  var burger = document.querySelector('.burger');
  var nav = document.getElementById('site-nav');
  if (!burger || !nav) return;
  var scrim = document.createElement('div');
  scrim.className = 'scrim';
  document.body.appendChild(scrim);
  var close = document.createElement('button');
  close.type = 'button';
  close.className = 'nav-close';
  close.textContent = 'بستن ✕';
  nav.insertBefore(close, nav.firstChild);
  var cta = document.createElement('a');
  cta.className = 'btn primary nav-cta';
  cta.href = 'play.html';
  cta.textContent = 'ورود به بازی';
  nav.appendChild(cta);
  var icons = ['⌂', '▶', '?', '✦'];
  [].forEach.call(nav.querySelectorAll('a:not(.nav-cta)'), function (a, i) { a.setAttribute('data-i', icons[i] || '•'); });
  function set(open) {
    nav.classList.toggle('open', open);
    scrim.classList.toggle('on', open);
    burger.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) { close.focus(); } else { burger.focus(); }
  }
  burger.addEventListener('click', function () { set(!nav.classList.contains('open')); });
  close.addEventListener('click', function () { set(false); });
  scrim.addEventListener('click', function () { set(false); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && nav.classList.contains('open')) set(false); });
  nav.addEventListener('click', function (e) {
    if (e.target.tagName === 'A') { set(false); }
  });
})();

(function () {
  var els = document.querySelectorAll('.rv');
  if (!('IntersectionObserver' in window)) { els.forEach(function (el) { el.classList.add('in'); }); return; }
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } });
  }, { threshold: 0.12 });
  els.forEach(function (el) { io.observe(el); });
})();
