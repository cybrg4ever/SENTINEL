import './sentinel.css';

export default { title: 'SENTINEL / Components', parameters: { layout: 'centered' } };
const panel = (html) => `<div class="sentinel-preview">${html}</div>`;
export const Buttons = { render: () => panel('<div class="sentinel-row"><button class="sentinel-button primary">Open report</button><button class="sentinel-button">Dismiss</button><button class="sentinel-button" disabled>Unavailable</button></div>') };
export const Status = { render: () => panel('<div class="sentinel-row"><span class="sentinel-chip pass">Passed</span><span class="sentinel-chip review">Needs review</span><span class="sentinel-chip neutral">Not assessed</span></div>') };
export const Metric = { render: () => panel('<section class="sentinel-card"><small>Imported reports · Demo</small><strong>08</strong><span>Saved review evidence</span></section>') };
export const Loading = { render: () => panel('<section class="sentinel-card" aria-busy="true" aria-label="Loading preview"><span>Loading report preview</span><div class="sentinel-skeleton"></div><div class="sentinel-skeleton short"></div></section>') };
export const Empty = { render: () => panel('<section class="sentinel-card"><strong>No reports yet</strong><span>Saved reports appear here when available.</span></section>') };
