// Tiny interaction helpers for the static clone.
document.addEventListener('DOMContentLoaded', () => {
  // Smooth open of all anchor links already handled by CSS; nothing else required.
  // Optional: highlight active nav section
  const links = document.querySelectorAll('.nav-links a');
  const sections = [...links].map(l => document.querySelector(l.getAttribute('href'))).filter(Boolean);
  const obs = new IntersectionObserver((entries) => {
    entries.forEach(e => {
      if (e.isIntersecting) {
        links.forEach(l => l.classList.toggle('active', l.getAttribute('href') === '#' + e.target.id));
      }
    });
  }, { rootMargin: '-40% 0px -55% 0px' });
  sections.forEach(s => obs.observe(s));
});
