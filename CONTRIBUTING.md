# Contributing

1. Fork the repository and create a branch.
2. Make your change. The app is plain HTML, CSS and JavaScript in `index.html`; pure logic lives in `<script id="core">`.
3. Add a test in `tests/scope.test.js` for any change to scope matching or policy parsing.
4. Run `npm test` and make sure everything passes.
5. Open a pull request that explains what changed and why.

## Design rules

- Default deny. When in doubt, block or ask the user.
- Out-of-scope always beats in-scope.
- Never run tools or send requests to targets.
- No workflows for denial of service, mass brute force, social engineering, physical intrusion or data exfiltration.
- Use fictional domains (`*.example`) in tests and examples.
