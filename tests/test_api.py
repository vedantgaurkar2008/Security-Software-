import io
import pytest

from backend.app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def test_health_endpoint(client):
    response = client.get("/api/health")

    assert response.status_code == 200

    data = response.get_json()

    assert data["application"] == "SCOPE"
    assert data["status"] == "online"


def test_analyze_without_file(client):
    response = client.post("/api/analyze")

    assert response.status_code == 400

    data = response.get_json()
    assert data["status"] == "error"


def test_analyze_without_filename(client):
    response = client.post(
        "/api/analyze",
        data={"file": (io.BytesIO(b""), "")},
        content_type="multipart/form-data"
    )

    assert response.status_code == 400


def test_analyze_invalid_extension(client):
    response = client.post(
        "/api/analyze",
        data={
            "file": (
                io.BytesIO(b"this is not a csv"),
                "capture.txt"
            )
        },
        content_type="multipart/form-data"
    )

    assert response.status_code == 400


def test_analyze_valid_csv(client):
    csv_content = (
        '"No.","Time","Source","Destination","Protocol","Length","Info"\n'
        '"1","2026-12-25 10:00:01","192.168.1.10",'
        '"192.168.1.1","DNS","74","Standard query"\n'
    )

    response = client.post(
        "/api/analyze",
        data={
            "file": (
                io.BytesIO(csv_content.encode("utf-8")),
                "test_capture.csv"
            )
        },
        content_type="multipart/form-data"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "success"
    assert data["analysis"]["file_information"]["total_packets"] == 1
    assert data["report"]["filename"].endswith(".pdf")


def test_report_download(client):
    # First generate a report through the API.
    csv_content = (
        '"No.","Time","Source","Destination","Protocol","Length","Info"\n'
        '"1","2026-12-25 10:00:01","192.168.1.10",'
        '"192.168.1.1","DNS","74","Standard query"\n'
    )

    response = client.post(
        "/api/analyze",
        data={
            "file": (
                io.BytesIO(csv_content.encode("utf-8")),
                "report_test.csv"
            )
        },
        content_type="multipart/form-data"
    )

    assert response.status_code == 200

    report_filename = response.get_json()["report"]["filename"]

    # Download the generated report.
    download_response = client.get(
        f"/api/report/{report_filename}"
    )

    assert download_response.status_code == 200
    assert download_response.mimetype == "application/pdf"
    assert download_response.data.startswith(b"%PDF")