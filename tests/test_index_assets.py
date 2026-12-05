"""The SPA's asset URLs change whenever the assets do, not just on a release.

They were stamped with the version alone, so a dashboard fix deployed between
releases kept being served from browser caches as the old app.js."""
import re

from secwatch import __version__, web


def test_asset_urls_carry_a_content_hash():
    html = web._INDEX_HTML
    stamp = re.escape(__version__) + r"-[0-9a-f]{8}"
    assert re.search(r'static/app\.js\?v=' + stamp + '"', html)
    assert re.search(r'static/style\.css\?v=' + stamp + '"', html)


def test_visible_version_label_is_still_the_plain_version():
    assert f"v{__version__} <span" in web._INDEX_HTML
    assert "__V__" not in web._INDEX_HTML and "__ASSET_V__" not in web._INDEX_HTML
