/* ==========================================================================
   NetShieldAI Base Layout UI & Theme Controller
   Externalized from base.html so strict CSP (no 'unsafe-inline') works cleanly.
   ========================================================================== */

(function () {
  function applyInitialTheme() {
    try {
      const saved = localStorage.getItem('theme');
      if (saved === 'light') {
        document.body.classList.add('light-mode');
        document.body.classList.remove('theme-auto');
      } else if (saved === 'dark') {
        document.body.classList.remove('light-mode', 'theme-auto');
      } else {
        document.body.classList.add('theme-auto');
        if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
          document.body.classList.add('light-mode');
        }
      }
    } catch (e) {
      // Ignore storage restrictions
    }
  }

  function updateThemeUI() {
    const isLight = document.body.classList.contains('light-mode');
    const themeIcon = document.getElementById('theme-icon');
    const themeText = document.getElementById('theme-text');
    if (themeIcon && themeText) {
      themeIcon.textContent = isLight ? 'dark_mode' : 'light_mode';
      themeText.textContent = isLight ? 'MODE: LIGHT' : 'MODE: DARK';
    }
    const mobIcon = document.getElementById('mob-theme-icon');
    const mobText = document.getElementById('mob-theme-text');
    if (mobIcon) mobIcon.textContent = isLight ? 'dark_mode' : 'light_mode';
    if (mobText) mobText.textContent = isLight ? 'MODE: LIGHT' : 'MODE: DARK';
  }

  function toggleTheme() {
    const isLight = document.body.classList.toggle('light-mode');
    document.body.classList.remove('theme-auto');
    try {
      localStorage.setItem('theme', isLight ? 'light' : 'dark');
    } catch (e) {}
    updateThemeUI();
    window.dispatchEvent(new Event('themeChanged'));
  }

  window.toggleTheme = toggleTheme;
  window.updateThemeUI = updateThemeUI;

  // Run immediately if body exists (script placed right after <body>)
  if (document.body) {
    applyInitialTheme();
  }

  document.addEventListener('DOMContentLoaded', function () {
    applyInitialTheme();
    updateThemeUI();

    // Delegated theme toggle links (no inline onclick or javascript: URLs)
    document.addEventListener('click', function (e) {
      const themeBtn = e.target.closest('[data-action="toggle-theme"]');
      if (themeBtn) {
        e.preventDefault();
        toggleTheme();
      }
    });

    // --- Scroll-Aware Navbar ---
    const navbar = document.getElementById('main-navbar');
    if (navbar) {
      const onScroll = () => navbar.classList.toggle('scrolled', window.scrollY > 10);
      window.addEventListener('scroll', onScroll, { passive: true });
      onScroll();
    }

    // --- Flash Message Auto-Dismiss & Close ---
    const flashContainer = document.querySelector('.flash-container');
    if (flashContainer) {
      flashContainer.querySelectorAll('.alert').forEach(function (alert) {
        setTimeout(function () {
          if (alert && alert.parentNode) {
            alert.classList.add('hiding');
            alert.addEventListener('animationend', () => alert.remove(), { once: true });
          }
        }, 5000);
      });
      flashContainer.addEventListener('click', function (e) {
        const btn = e.target.closest('.alert-close');
        if (!btn) return;
        const alert = btn.closest('.alert');
        if (alert) {
          alert.classList.add('hiding');
          alert.addEventListener('animationend', () => alert.remove(), { once: true });
        }
      });
    }

    // --- Mobile Drawer Logic ---
    const toggle = document.getElementById('mobile-menu-toggle');
    const drawer = document.getElementById('mobile-nav-drawer');
    const backdrop = document.getElementById('nav-backdrop');
    const closeBtn = document.getElementById('nav-drawer-close');

    function openDrawer() {
      if (!drawer) return;
      drawer.classList.add('show-mobile');
      if (backdrop) backdrop.classList.add('visible');
      if (toggle) {
        toggle.classList.add('is-open');
        toggle.setAttribute('aria-expanded', 'true');
      }
      document.body.classList.add('nav-open');
    }

    function closeDrawer() {
      if (!drawer) return;
      drawer.classList.remove('show-mobile');
      if (backdrop) backdrop.classList.remove('visible');
      if (toggle) {
        toggle.classList.remove('is-open');
        toggle.setAttribute('aria-expanded', 'false');
      }
      document.body.classList.remove('nav-open');
    }

    if (toggle) {
      toggle.addEventListener('click', function (e) {
        e.stopPropagation();
        drawer && drawer.classList.contains('show-mobile') ? closeDrawer() : openDrawer();
      });
    }

    if (closeBtn) closeBtn.addEventListener('click', closeDrawer);
    if (backdrop) backdrop.addEventListener('click', closeDrawer);

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') closeDrawer();
    });

    if (drawer) {
      drawer.querySelectorAll('a').forEach(function (link) {
        link.addEventListener('click', function () {
          if (!link.hasAttribute('data-action')) closeDrawer();
        });
      });
    }

    // --- Desktop Profile Dropdown ---
    const profileButton = document.getElementById('profile-button');
    const dropdownContent = document.getElementById('profile-dropdown-content');

    if (profileButton && dropdownContent) {
      profileButton.addEventListener('click', function (event) {
        event.stopPropagation();
        const isVisible = dropdownContent.style.display === 'block';
        dropdownContent.style.display = isVisible ? 'none' : 'block';
        profileButton.classList.toggle('open', !isVisible);
      });

      window.addEventListener('click', function (event) {
        if (!dropdownContent.contains(event.target) && !profileButton.contains(event.target)) {
          dropdownContent.style.display = 'none';
          profileButton.classList.remove('open');
        }
      });
    }

    // --- Scroll Animation (Intersection Observer) ---
    if ('IntersectionObserver' in window) {
      const observer = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) entry.target.classList.add('is-visible');
          });
        },
        { threshold: 0.1 }
      );
      document.querySelectorAll('.fade-in-element').forEach((el) => observer.observe(el));
    }
  });
})();
