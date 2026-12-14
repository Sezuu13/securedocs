/**
 * SecureDocs — Login Page Interactions (Vanilla JS, CSP-safe)
 * Handles password visibility toggle, Caps Lock detection,
 * empty-field validation, and loading state without layout shift.
 */
(function () {
  'use strict';

  const form = document.getElementById('loginForm');
  const usernameInput = document.getElementById('username');
  const passwordInput = document.getElementById('password');
  const toggleBtn = document.getElementById('togglePassword');
  const capsWarning = document.getElementById('capsLockWarning');
  const usernameError = document.getElementById('usernameError');
  const passwordError = document.getElementById('passwordError');
  const submitBtn = document.getElementById('submitBtn');
  const submitLabel = document.getElementById('submitLabel');

  if (!form || !usernameInput || !passwordInput || !submitBtn) {
    return;
  }

  // Show / hide password toggle
  if (toggleBtn) {
    toggleBtn.addEventListener('click', function () {
      const isHidden = passwordInput.type === 'password';
      passwordInput.type = isHidden ? 'text' : 'password';
      toggleBtn.setAttribute('aria-pressed', String(isHidden));
      toggleBtn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
      toggleBtn.textContent = isHidden ? 'Hide' : 'Show';
    });
  }

  // Caps Lock detection on password field
  function updateCapsLock(event) {
    if (!capsWarning || typeof event.getModifierState !== 'function') {
      return;
    }
    const capsOn = event.getModifierState('CapsLock');
    capsWarning.hidden = !capsOn;
  }

  passwordInput.addEventListener('keydown', updateCapsLock);
  passwordInput.addEventListener('keyup', updateCapsLock);
  passwordInput.addEventListener('blur', function () {
    if (capsWarning) {
      capsWarning.hidden = true;
    }
  });

  // Inline empty-field validation helpers
  function setFieldError(input, errorEl, message) {
    if (!errorEl) return;
    if (message) {
      input.setAttribute('aria-invalid', 'true');
      errorEl.textContent = message;
      errorEl.hidden = false;
    } else {
      input.removeAttribute('aria-invalid');
      errorEl.textContent = '';
      errorEl.hidden = true;
    }
  }

  usernameInput.addEventListener('input', function () {
    if (usernameInput.value.trim() !== '') {
      setFieldError(usernameInput, usernameError, '');
    }
  });

  passwordInput.addEventListener('input', function () {
    if (passwordInput.value !== '') {
      setFieldError(passwordInput, passwordError, '');
    }
  });

  form.addEventListener('submit', function (event) {
    if (submitBtn.disabled) {
      event.preventDefault();
      return;
    }

    const missingUsername = usernameInput.value.trim() === '';
    const missingPassword = passwordInput.value === '';

    setFieldError(
      usernameInput,
      usernameError,
      missingUsername ? 'Enter your username.' : ''
    );
    setFieldError(
      passwordInput,
      passwordError,
      missingPassword ? 'Enter your password.' : ''
    );

    if (missingUsername || missingPassword) {
      event.preventDefault();
      (missingUsername ? usernameInput : passwordInput).focus();
      return;
    }

    // Loading state (disabled button, fixed dimensions prevent layout shift)
    submitBtn.disabled = true;
    submitBtn.setAttribute('aria-busy', 'true');
    submitBtn.classList.add('is-loading');
    if (submitLabel) {
      submitLabel.textContent = 'Signing in...';
    }
  });
})();
