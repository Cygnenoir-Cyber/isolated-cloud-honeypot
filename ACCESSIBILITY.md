# Accessibility

We want the operator console and the documentation site to work for
everyone, including people who use a keyboard, a screen reader, zoom or
reduced motion.

## Our goal

We aim to meet the
[Web Content Accessibility Guidelines (WCAG) 2.2](https://www.w3.org/TR/WCAG22/)
at level AA for the operator console (`/console`) and the documentation site.

## What we do

* Pages use semantic HTML: headings, tables with header cells, labelled forms
  and navigation landmarks with `aria-label`.
* The current page in the navigation is marked with `aria-current`.
* Every link, button and input shows a visible focus outline.
* Animations stop when the browser asks for reduced motion
  (`prefers-reduced-motion`).
* Decorative charts are hidden from screen readers, and the numbers they show
  are also given as text.
* The console needs no JavaScript to read data; scripts only refresh it.

## Supported environments

* Current versions of Firefox, Chrome, Edge and Safari on desktop.
* Screen readers: NVDA and JAWS on Windows, VoiceOver on macOS.

## Known limitations

* The world map on the overview is visual. The same information is in the
  top countries list and in the location column of the request tables.
* Sparklines, bars and gauges are hidden from screen readers; the totals they
  summarise are shown as numbers on the same page.
* The console is built for desktop screens. It works when zoomed, but some
  wide tables scroll sideways on small screens.
* The public decoy site imitates a real product on purpose and is not part of
  this statement.

## Reporting a barrier

If something in the console or the documentation is hard or impossible to
use, please
[open an issue](https://github.com/Cygnenoir-Cyber/isolated-cloud-honeypot/issues/new/choose)
and tell us:

* the page or feature,
* what you tried to do and what happened,
* your browser, operating system and any assistive technology you use.

We aim to reply within 10 working days.
