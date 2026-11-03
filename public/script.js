// Interaction helpers for the Robo Deebo front door.
document.addEventListener('DOMContentLoaded', () => {
  // Smooth open of all anchor links already handled by CSS; nothing else required.
  // Optional: highlight active nav section
  const links = document.querySelectorAll('.nav-links a');
  const sections = [...links]
    .filter(l => (l.getAttribute('href') || '').startsWith('#'))
    .map(l => document.querySelector(l.getAttribute('href')))
    .filter(Boolean);
  const obs = new IntersectionObserver((entries) => {
    entries.forEach(e => {
      if (e.isIntersecting) {
        links.forEach(l => l.classList.toggle('active', l.getAttribute('href') === '#' + e.target.id));
      }
    });
  }, { rootMargin: '-40% 0px -55% 0px' });
  sections.forEach(s => obs.observe(s));
});

// Private beta invite form -> POST /api/invite
document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('invite-form');
  if (!form) return;

  const status = document.getElementById('invite-status');
  const button = form.querySelector('button[type="submit"]');

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const payload = Object.fromEntries(new FormData(form).entries());

    if (status) {
      status.textContent = '';
      status.classList.remove('success', 'error');
    }
    if (button) {
      button.disabled = true;
      button.textContent = 'Sending...';
    }

    try {
      const res = await fetch('/api/invite', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
      if (status) {
        status.textContent = body.message || 'You are on the list. Watch your inbox.';
        status.classList.add('success');
      }
      form.reset();
    } catch (err) {
      if (status) {
        status.textContent = `Could not submit: ${err.message || 'network error'}. Email iam3two@gmail.com instead.`;
        status.classList.add('error');
      }
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = 'Request an invite';
      }
    }
  });
});
