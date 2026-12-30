# Operator console

The console lives at `/console` on the instance, over HTTPS only, and needs an
operator session. Without a session every console URL, pages, API and assets
alike, answers the same redirect to `/login`, so nothing confirms which console
addresses exist. It is read-only except for the logout button and the
AbuseIPDB key form.

The layout is a left rail (logo, navigation, instance card), a top bar (page
title, time range 1h, 24h, 7d or 30d, search, live indicator), the content and a
footer, in a light palette. Everything an attacker controls is HTML-escaped. The
pages work without JavaScript; one small first-party script adds live updates.

## Pages

| Path | What it shows |
| --- | --- |
| `/console` | Overview: six stat cards with sparklines (requests, unique IPs, countries, AbuseIPDB flagged with score 75 or more, canary replays, login attempts), world map, top countries, client mix, live request table, IP profile panel. |
| `/console/feed` | Full request table with filters (client class, status, method, score band, country) and paging. |
| `/console/map` | Full-width world map and a country table. |
| `/console/ips` | Source IPs ranked by requests, with location, network, AbuseIPDB score, first and last seen. |
| `/console/ip/<ip>` | One IP: score gauge, AbuseIPDB fields, location, requests over time, top paths, user agents, JA3 and JA4, all its requests. |
| `/console/canaries` | Canary replays: which fake key, where, when, by whom. |
| `/console/logins` | Login attempts, lockouts and usernames tried. Passwords are never stored. |
| `/console/integrations` | The AbuseIPDB key form and status. |
| `/console/settings` | Read-only view of the running configuration (target, env, destination, region, release, retention). |

## The map

An inline SVG generated on the server, drawn on an equirectangular world
outline. Each location (rounded to one degree) is a circle sized by request
count and coloured by its worst AbuseIPDB score band, grey when unknown. The
honeypot's own region is marked, and arcs run from the top 30 locations to it.
Hover shows a title; clicking a point filters the feed. Sources with an unknown
or private location are counted but not drawn.

## Score bands

| Band | Score |
| --- | --- |
| High | 75 to 100 |
| Medium | 25 to 74 |
| Low | 0 to 24 |
| Unknown | no result yet |

## Live updates

With JavaScript on, the overview polls for new requests every 5 seconds while
the tab is visible, refreshes the summary every 60 seconds and opens the IP
profile panel when you click a row. Without it, rows are plain links.

## Operator traffic

Your own requests are still recorded for audit, tagged `operator=1`, and left
out of every statistic, the map and the feed by default.

## Internal API

JSON under `/console/api/`, GET only, session required, `Cache-Control:
no-store`: `summary`, `requests`, `map`, `ip/<ip>` and `intel/status`. Inputs
are validated strictly and unknown parameters are rejected with 400.
