# upgradetoday

**Do I need to upgrade today?** One page showing the latest releases of WordPress, Drupal 10, 11 and 12, and the four newest PHP branches, with only the *critical* vulnerabilities each latest release fixes.

Live at [upgradetoday.dev](https://upgradetoday.dev).

## How it works

A GitHub Action runs `upgradetoday.py` every hour. It builds a single static `index.html` and publishes it with GitHub Pages. There is no server.

| Data | Source |
|---|---|
| WordPress version | [endoflife.date](https://endoflife.date) API |
| Drupal versions | [drupal.org release feed](https://updates.drupal.org/release-history/drupal/current) and [endoflife.date](https://endoflife.date); whichever knows the newer release wins. Set the majors shown with `DRUPAL_MAJORS`. |
| PHP versions | [php.net](https://www.php.net/releases/active.php) and [endoflife.date](https://endoflife.date); whichever knows the newer release wins. Set how many branches show with `PHP_BRANCHES_SHOWN`. |
| WordPress critical fixes | [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) API, filtered to core entries rated Critical whose patched versions include the latest release |
| Drupal critical fixes | [drupal.org core security advisories](https://www.drupal.org/security), filtered to *Critical* and *Highly critical* advisories that name the latest release as the fix |
| PHP critical fixes | [php-src security advisories](https://github.com/php/php-src/security/advisories) on GitHub, filtered to *critical* advisories whose patched versions include the latest release |

When a release fixes more than one critical vulnerability, its card shows **2+** and links to the advisory list. `latest.json` always has every one.

## Run it yourself

Requires Python 3 only. There are no dependencies.

```bash
export WORDFENCE_API_KEY="your-free-key"   # from wordfence.com → Account → Integrations
python3 upgradetoday.py                    # preview at http://localhost:8000
python3 upgradetoday.py --build site/index.html   # or write the static page
```

## Credits

Idea and design by Ben. Code written with Claude (Anthropic).
