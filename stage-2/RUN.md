# Run Exposure Stage 2

From the repository root, build the image and start a container with the API on port 8080.

```sh
docker build -t exposure-stage-2 stage-2
docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure-stage-2
```

Check readiness at `GET http://localhost:8080/health`. Initialize teams, deployments,
and tokens with `POST /_test/reset` before using the authenticated endpoints.
Open `http://localhost:8080/dashboard` and enter the ops token to view the fleet.
To continue from Stage 1, send the JSON from its `GET /_test/export` to the Stage 2
service's `POST /_test/import`.

`docker restart exposure-stage-2` retains the database. To retain data when replacing
the container as well, add `-v exposure-stage-2-data:/app/data` to the run command.
The image requires no outbound network access at runtime.

The planner ranks upgrades by the total current weight they close. Plain upgrades
take one slot per deployment. Upgrades in other ecosystems share a slot for each
package and target version. At capacity the planner can still add upgrades to
existing groups. It excludes yanked targets and frozen deployments.
