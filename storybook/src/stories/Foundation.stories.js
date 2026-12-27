import './sentinel.css';
import './foundation.css';
import { icon } from './lucide-icons.js';

export default {
  title: 'SENTINEL / Foundations',
  parameters: { layout: 'fullscreen' },
};

const items = [
  ['layout-dashboard', 'Overview'], ['activity', 'Activity'],
  ['server', 'Assets'], ['folder-archive', 'Evidence'],
  ['shield-alert', 'Findings'], ['list-checks', 'Remediation'],
  ['file-text', 'Reports'], ['blocks', 'Components'],
  ['layout-grid', 'Screens'], ['settings', 'Settings'],
  ['search', 'Search'], ['bell', 'Notifications'],
  ['chevron-right', 'Navigate'], ['x', 'Close'],
  ['panel-left-close', 'Collapse'], ['check', 'Confirm'],
];

function foundation(title, caption) {
  const root = document.createElement('section');
  root.className = 'sentinel-preview foundation';
  root.innerHTML = `<header><h1>${title}</h1><p>${caption}</p></header>`;
  return root;
}

export const Icons = {
  render() {
    const root = foundation('Icon system', 'Lucide · 1.75 stroke · consistent rounded outlines');
    root.insertAdjacentHTML('beforeend', `
      <fieldset class="foundation-picker"><legend>Icon size</legend>
        ${[16,20,24].map(n => `<label><input type="radio" name="icon-size" value="${n}" ${n===20?'checked':''}> ${n}px</label>`).join('')}
      </fieldset>
      <div class="foundation-grid" role="list"></div>`);
    const grid = root.querySelector('.foundation-grid');
    const draw = size => { grid.innerHTML = items.map(([name,label]) =>
      `<div class="foundation-icon" role="listitem"><span class="foundation-symbol">${icon(name,size)}</span><strong>${label}</strong><small>${name}</small></div>`).join(''); };
    draw(20);
    root.querySelectorAll('input').forEach(input => input.addEventListener('change', () => draw(Number(input.value))));
    return root;
  },
};

export const Motion = {
  render() {
    const root = foundation('Motion and accessibility', '150–200 ms transitions; reduced-motion preferences always respected.');
    root.insertAdjacentHTML('beforeend', `
      <label class="foundation-toggle"><input type="checkbox" data-motion-toggle> Reduce motion in this preview</label>
      <div class="foundation-motion-cards">
        <section><h2>Hover and focus</h2><button class="sentinel-button foundation-action">${icon('check',16)} Confirm sample</button><p role="status" data-confirm-status>Ready</p></section>
        <section><h2>Detail panel</h2><button class="sentinel-button foundation-action" data-open>${icon('file-text',16)} Open sample report</button><p>200 ms panel entrance</p></section>
      </div>
      <dialog class="foundation-dialog" aria-labelledby="foundation-dialog-title">
        <header><h2 id="foundation-dialog-title">Sample report</h2><button class="sentinel-button foundation-close" aria-label="Close report">${icon('x',20)}</button></header>
        <p>Illustrative report preview. No real assessment data.</p>
        <button class="sentinel-button" data-dismiss>Dismiss</button>
      </dialog>`);
    const dialog = root.querySelector('dialog');
    const open = root.querySelector('[data-open]');
    root.querySelector('[data-motion-toggle]').addEventListener('change', e => root.classList.toggle('reduce-motion', e.target.checked));
    root.querySelector('.foundation-action').addEventListener('click', () => root.querySelector('[data-confirm-status]').textContent = 'Sample confirmed');
    open.addEventListener('click', () => dialog.showModal());
    root.querySelectorAll('.foundation-close,[data-dismiss]').forEach(btn => btn.addEventListener('click', () => dialog.close()));
    dialog.addEventListener('close', () => open.focus());
    return root;
  },
};
