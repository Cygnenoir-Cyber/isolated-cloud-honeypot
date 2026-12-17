"""The operator console: pages, internal JSON API and assets under /console.

Everything here is served over HTTPS to a valid operator session only.
Requests without one get exactly what /console gave before: a redirect to
/login for pages, and 404 for the API and assets (never confirming they exist).
"""
