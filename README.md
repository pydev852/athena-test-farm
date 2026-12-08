# ui-smooth

CI test branch for [Kin69/Athena](https://github.com/Kin69/Athena): builds Athena release APKs from the commits in
`data/uismooth/run.json` and measures how fast its UI starts (cold, warm and hot starts, time to the drawn app list) and
how smooth it is (frame timing while scrolling the app list, opening app details and Settings screens, typing a search,
the Logs screen), on Android emulators with a phone-like app list. Workflow `.github/workflows/uismooth.yml`, script
`scripts/uismooth.py`; `scripts/uismooth_patch.py` holds the measurement-only build changes.
