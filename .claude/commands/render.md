Render Kustomize manifests for inspection.

Ask the user which environment to render (development, staging, production, or hub). Default to development if not specified via $ARGUMENTS.

Steps:
1. Run `task clean` to remove any previous rendered output
2. Run `task render ENVIRONMENT=<env>` to render the chosen environment's overlays, the roots every cluster renders alike and the catalog charts
3. List all files in `rendered/` with their sizes
4. Offer to show the contents of any specific rendered file

If rendering fails, diagnose the kustomize build error and suggest fixes.
