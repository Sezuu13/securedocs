/**
 * SecureDocs - WCAG 2.2 AA Contrast Verification Script
 * Computes relative luminance & contrast ratios for all light/dark theme tokens,
 * including alpha-composited translucent row overlays.
 * Usage: node scripts/contrast_check.js
 */
'use strict';

const fs = require('fs');
const path = require('path');

const css = fs.readFileSync(path.join(__dirname, '..', 'assets', 'css', 'style.css'), 'utf8');

function extractVars(block) {
    const vars = {};
    const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
    let m;
    while ((m = re.exec(block)) !== null) {
        vars[m[1]] = m[2].replace(/\/\*[\s\S]*?\*\//g, '').trim();
    }
    return vars;
}

const lightMatch = css.match(/:root,\s*:root\[data-theme="light"\]\s*\{([\s\S]*?)\n\}/);
const darkMatch = css.match(/:root\[data-theme="dark"\],\s*\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/);

if (!lightMatch || !darkMatch) {
    console.error('Could not locate light/dark theme blocks in style.css');
    process.exit(1);
}

const themes = {
    light: extractVars(lightMatch[1]),
    dark: extractVars(darkMatch[1]),
};

function resolveVar(vars, val, depth = 0) {
    if (!val || depth > 5) return val;
    const m = val.match(/^var\((--[a-z0-9-]+)\)$/i);
    if (m && vars[m[1]]) return resolveVar(vars, vars[m[1]], depth + 1);
    return val;
}

function parseColor(str) {
    if (!str) return null;
    if (str.startsWith('#')) {
        let hex = str.slice(1);
        if (hex.length === 3) hex = hex.split('').map((c) => c + c).join('');
        return {
            r: parseInt(hex.slice(0, 2), 16),
            g: parseInt(hex.slice(2, 4), 16),
            b: parseInt(hex.slice(4, 6), 16),
            a: 1,
        };
    }
    const m = str.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
    if (m) {
        return { r: +m[1], g: +m[2], b: +m[3], a: m[4] !== undefined ? +m[4] : 1 };
    }
    return null;
}

function composite(fg, bg) {
    const a = fg.a;
    return {
        r: Math.round(fg.r * a + bg.r * (1 - a)),
        g: Math.round(fg.g * a + bg.g * (1 - a)),
        b: Math.round(fg.b * a + bg.b * (1 - a)),
        a: 1,
    };
}

function luminance(c) {
    const srgb = [c.r, c.g, c.b].map((v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * srgb[0] + 0.7152 * srgb[1] + 0.0722 * srgb[2];
}

function contrastRatio(fgStr, bgStr, baseBgStr, vars) {
    const fg = parseColor(resolveVar(vars, fgStr));
    let bg = parseColor(resolveVar(vars, bgStr));
    const base = parseColor(resolveVar(vars, baseBgStr));
    if (!fg || !bg) return null;
    if (bg.a < 1 && base) bg = composite(bg, base);
    const l1 = luminance(fg);
    const l2 = luminance(bg);
    const lighter = Math.max(l1, l2);
    const darker = Math.min(l1, l2);
    return (lighter + 0.05) / (darker + 0.05);
}

let failures = 0;

for (const [themeName, vars] of Object.entries(themes)) {
    const base = vars['--bg-surface'];
    const checks = [
        ['text-primary on bg-surface', '--text-primary', '--bg-surface'],
        ['text-secondary on bg-surface', '--text-secondary', '--bg-surface'],
        ['text-muted on bg-surface', '--text-muted', '--bg-surface'],
        ['text-muted on bg-canvas', '--text-muted', '--bg-canvas'],
        ['text-muted on bg-subtle', '--text-muted', '--bg-subtle'],
        ['row-normal', '--text-primary', '--bg-surface'],
        ['row-hover', '--text-primary', '--row-hover-bg'],
        ['row-zebra', '--text-primary', '--row-zebra-bg'],
        ['row-selected', '--text-primary', '--row-selected-bg'],
        ['row-info', '--on-info', '--row-info-bg'],
        ['row-warning', '--on-warning', '--row-warning-bg'],
        ['row-critical / tampered', '--on-critical', '--row-critical-bg'],
        ['row-locked', '--on-locked', '--row-locked-bg'],
        ['alert-success', '--on-success', '--success-bg'],
        ['alert-error', '--on-danger', '--danger-bg'],
        ['alert-warning', '--on-warning', '--warning-bg'],
        ['alert-info', '--on-info', '--info-bg'],
        ['badge-dept', '--badge-dept-text', '--badge-dept-bg'],
        ['badge-role', '--badge-role-text', '--badge-role-bg'],
        ['badge-neutral', '--neutral-text', '--neutral-bg'],
        ['btn-danger', '#ffffff', '--btn-danger-bg'],
        ['btn-success', '#ffffff', '--btn-success-bg'],
        ['btn-warning', '#ffffff', '--btn-warning-bg'],
    ];

    console.log(`\n=== THEME: ${themeName.toUpperCase()} ===`);
    for (const [label, fgTok, bgTok] of checks) {
        const fgVal = fgTok.startsWith('#') ? fgTok : vars[fgTok];
        const bgVal = vars[bgTok];
        const ratio = contrastRatio(fgVal, bgVal, base, vars);
        const pass = ratio !== null && ratio >= 4.5;
        if (!pass) failures++;
        console.log(`${pass ? 'PASS' : 'FAIL'}  ${label.padEnd(30)} ${ratio ? ratio.toFixed(2) + ':1' : 'N/A'}`);
    }
}

console.log(`\nTotal contrast failures (< 4.5:1): ${failures}`);
process.exit(failures > 0 ? 1 : 0);
