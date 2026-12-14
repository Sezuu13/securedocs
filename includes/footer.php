<?php
/**
 * SecureDocs - Authenticated Layout Footer + Session Timeout Warning Modal
 */

declare(strict_types=1);
?>
        </main>

        <footer class="app-footer">
            <span><?= e(APP_NAME) ?> v<?= e(APP_VERSION) ?> — Local Isolated IAS Security Environment</span>
            <span>SHA-256 Verified &middot; RBAC Enforced &middot; Immutable Audit Trail</span>
        </footer>
    </div>
</div>

<!-- Session Inactivity Timeout Warning Modal -->
<div class="modal-backdrop is-hidden" id="sessionTimeoutModal" role="dialog" aria-modal="true" aria-labelledby="timeoutModalTitle">
    <div class="modal-card">
        <div class="modal-header">
            <div class="state-icon state-icon-warning">
                <?= svg_icon('alert', 'icon-md') ?>
            </div>
            <h2 id="timeoutModalTitle">Session Expiring Soon</h2>
        </div>
        <p class="text-muted">
            For your security, your SecureDocs session will automatically terminate in
            <strong id="timeoutCountdown" class="mono">02:00</strong> due to inactivity.
        </p>
        <div class="btn-row">
            <button type="button" class="btn btn-primary" id="keepSessionAliveBtn">Stay Signed In</button>
            <form method="post" action="<?= e(app_url('logout.php')) ?>">
                <?= csrf_field() ?>
                <button type="submit" class="btn btn-secondary">Sign Out Now</button>
            </form>
        </div>
    </div>
</div>

<div class="toast-container" id="toastContainer" aria-live="polite"></div>
<script src="<?= e(app_url('assets/js/validation.js')) ?>" defer></script>
<?php if (!empty($loadDashboardJs)): ?>
<script src="<?= e(app_url('assets/js/dashboard.js')) ?>" defer></script>
<?php endif; ?>
</body>
</html>
