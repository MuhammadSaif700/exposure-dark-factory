# Run Exposure Stage 4

From the repository root, build the image and start a container with the API on port 8080.

```sh
docker build -t exposure-stage-4 stage-4
docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Check readiness at `GET http://localhost:8080/health`. Initialize teams, deployments,
and tokens with `POST /_test/reset` before using the authenticated endpoints.
Open `http://localhost:8080/dashboard` and enter the ops token to view the fleet.
To continue from an earlier stage, send the JSON from its `GET /_test/export` to
Stage 4's `POST /_test/import`. Stage 3 history remains readable. After importing
an earlier stage, late scans and `known` cutoffs start at that snapshot's highest
accepted day.

`docker restart exposure-stage-4` retains the database. To retain data when replacing
the container as well, add `-v exposure-stage-4-data:/app/data` to the run command.
The image requires no outbound network access at runtime.

The planner ranks exposure-closing upgrades by weight. It can add several upgrades
on a deployment together when their final versions satisfy all requirements
involving upgraded packages. Plain upgrades take one slot per deployment. Upgrades
in other ecosystems share a slot for each package and target version. The planner
excludes yanked targets and frozen deployments. It only prioritizes exposures with
unaccepted risk on the plan day.
