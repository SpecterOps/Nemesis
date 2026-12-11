import asyncio
import json
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import aiohttp
import click
from nemesis_cli.projects import find_project, parse_project_id, project_lookup_path, unknown_project_message


@dataclass
class TestResult:
    success: bool
    duration: float
    error: str | None = None


class APIStressTest:
    def __init__(
        self,
        file_path: str,
        num_submissions: int,
        base_url: str = "https://localhost",
        token: str = "",
        project: str = "stress-test",
    ):
        self.file_path = Path(file_path)
        self.num_submissions = num_submissions
        self.base_url = base_url
        self.token = token
        self.project = project  # a name or an id, as typed
        self.project_id: UUID | None = None  # resolved once by run_stress_test
        self.results: list[TestResult] = []
        self.file_bytes = b""  # read once by run_stress_test, sent by every submission

        # Configure logging
        logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
        self.logger = logging.getLogger(__name__)

    async def submit_single_file(self, session: aiohttp.ClientSession, submission_id: int) -> TestResult:
        start_time = time.time()

        try:
            # Prepare form data with both file and metadata
            form = aiohttp.FormData()
            form.add_field("file", self.file_bytes, filename=self.file_path.name)

            # Create metadata
            current_time = datetime.now(UTC)
            metadata = {
                "agent_id": f"stress-test-{submission_id}",
                "project_id": str(self.project_id),
                "timestamp": current_time.isoformat(),
                "path": str(self.file_path),
            }

            # Add metadata to form
            form.add_field("metadata", json.dumps(metadata), content_type="application/json")

            # Single request to submit both file and metadata
            async with session.post(f"{self.base_url}/api/files", data=form) as response:
                if response.status != 200:
                    return TestResult(
                        success=False,
                        duration=time.time() - start_time,
                        error=f"File upload failed with status {response.status}",
                    )

                result = await response.json()
                if not result.get("object_id") or not result.get("submission_id"):
                    return TestResult(
                        success=False, duration=time.time() - start_time, error=f"Invalid response format: {result}"
                    )

            return TestResult(success=True, duration=time.time() - start_time)

        except Exception as e:
            return TestResult(success=False, duration=time.time() - start_time, error=str(e))

    async def resolve_project(self, session: aiohttp.ClientSession) -> UUID:
        """The id of the project typed (a name or an id); a name is looked up with GET /api/projects?name=."""
        async with session.get(f"{self.base_url}{project_lookup_path(self.project)}") as response:
            if response.status != 200:
                raise click.ClickException(f"Looking up project '{self.project}' failed with status {response.status}")
            try:
                found = find_project(await response.json(), self.project)
            except ValueError as e:
                raise click.ClickException("Nemesis answered the project lookup with something unexpected") from e
        project_id = parse_project_id(str(found["id"])) if found else None
        if project_id is None:
            raise click.ClickException(unknown_project_message(self.project))
        return project_id

    async def run_stress_test(self):
        self.file_bytes = await asyncio.to_thread(self.file_path.read_bytes)
        connector = aiohttp.TCPConnector(limit=100)  # Limit concurrent connections
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        async with aiohttp.ClientSession(connector=connector, headers=headers) as session:
            self.project_id = await self.resolve_project(session)
            start_time = datetime.now(UTC)
            tasks = [self.submit_single_file(session, i) for i in range(self.num_submissions)]
            self.results = await asyncio.gather(*tasks)
        print(f"Files processed in: {datetime.now(UTC) - start_time} seconds")

    def print_results(self):
        successful = [r for r in self.results if r.success]
        failed = [r for r in self.results if not r.success]

        # Calculate statistics
        total_duration = sum(r.duration for r in self.results)
        avg_duration = total_duration / len(self.results) if self.results else 0

        self.logger.info("\nStress Test Results:")
        self.logger.info(f"Total submissions: {len(self.results)}")
        self.logger.info(f"Successful: {len(successful)}")
        self.logger.info(f"Failed: {len(failed)}")
        self.logger.info(f"Average duration: {avg_duration:.2f} seconds")
        self.logger.info(f"Total duration: {total_duration:.2f} seconds")
        self.logger.info(f"Requests per second: {len(self.results) / total_duration:.2f}")

        if failed:
            self.logger.info("\nErrors encountered:")
            for i, result in enumerate(failed):
                self.logger.error(f"Error {i + 1}: {result.error}")


@click.command(help="Stress test the file upload API: submit FILE_PATH NUM_SUBMISSIONS times.")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False))
@click.argument("num_submissions", type=click.IntRange(min=1))
@click.option("--base-url", default="https://localhost", show_default=True, help="Base URL of the API.")
@click.option(
    "-t", "--token", required=True, envvar="NEMESIS_API_TOKEN", show_envvar=True, help="Nemesis API token (nem_...)."
)
@click.option(
    "--project", required=True, help="Project to submit to, by name or id: it must exist and the token must reach it."
)
def main(file_path: str, num_submissions: int, base_url: str, token: str, project: str) -> None:
    stress_test = APIStressTest(file_path, num_submissions, base_url, token, project)

    # Run the stress test
    asyncio.run(stress_test.run_stress_test())
    stress_test.print_results()


if __name__ == "__main__":
    main()
