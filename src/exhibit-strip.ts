/** The exhibit strip: a jump menu to every exhibit and the Challenge, by their own names. */
const EXHIBITS = [
  ['ex1', 'The Ring'],
  ['ex2', 'Linkability and Key Images'],
  ['ex3', 'Ring Size vs Privacy'],
  ['ex4', 'Group Signatures'],
  ['ex5', 'Real World'],
  ['challenge', 'Challenge'],
] as const;

export const exhibitStripMarkup = (): string => `<nav class="exhibit-strip" aria-label="Exhibits">
        <ol role="list">
          ${EXHIBITS.map(([id, title], index) => `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span> ${title}</a></li>`).join('\n          ')}
        </ol>
      </nav>`;

// Mark the exhibit being read: the last one whose top has reached the place where a jump to it
// lands (its scroll-margin-top, just under the sticky top bar). render() replaces the strip, so
// the links and their targets are looked up again each time.
const markCurrentExhibit = (): void => {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  let current: HTMLAnchorElement | null = null;
  for (const link of links) {
    const target = document.getElementById(link.hash.slice(1));
    if (target && target.getBoundingClientRect().top <= parseFloat(getComputedStyle(target).scrollMarginTop) + 8) current = link;
  }
  for (const link of links) {
    if (link === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  }
};

let frame = 0;
/** Mark it again before the next paint; called on scroll, on resize and after every render(). */
export const refreshExhibitStrip = (): void => {
  frame ||= requestAnimationFrame(() => {
    frame = 0;
    markCurrentExhibit();
  });
};
window.addEventListener('scroll', refreshExhibitStrip, { passive: true });
window.addEventListener('resize', refreshExhibitStrip, { passive: true });

/** The page is drawn after the browser has looked for the address's #ex target, so go there once. */
export const openLinkedExhibit = (): void => {
  const linked = EXHIBITS.find(([id]) => id !== 'challenge' && location.hash === `#${id}`);
  if (linked) requestAnimationFrame(() => document.getElementById(linked[0])?.scrollIntoView({ block: 'start' }));
};
