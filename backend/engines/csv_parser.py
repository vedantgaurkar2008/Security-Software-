import csv
import io
from pathlib import Path
from datetime import datetime, timezone


class WiresharkCSVParser:
    """
    SCOPE - Wireshark CSV Parser

    Reads Wireshark CSV exports and converts packet records
    into a normalized format for further network analysis.
    """

    COLUMN_ALIASES = {
        "number": ["no.", "number", "frame.number", "packet number"],
        "time": ["time", "frame.time", "timestamp"],
        "source": ["source", "src", "ip.src", "ipv6.src"],
        "destination": ["destination", "dest", "dst", "ip.dst", "ipv6.dst"],
        "protocol": ["protocol", "proto"],
        "length": ["length", "len", "frame.len"],
        "info": ["info", "details"],
        "source_port": ["source port", "src port", "tcp.srcport", "udp.srcport"],
        "destination_port": [
            "destination port",
            "dst port",
            "tcp.dstport",
            "udp.dstport"
        ]
    }

    def __init__(self):
        self.warnings = []

    @staticmethod
    def normalize_header(header):
        """Normalize CSV column names."""
        return str(header).strip().lower()

    def detect_columns(self, headers):
        """Identify supported Wireshark CSV columns."""

        normalized_headers = {
            self.normalize_header(header): header
            for header in headers
        }

        detected = {}

        for field, aliases in self.COLUMN_ALIASES.items():
            for alias in aliases:
                if alias in normalized_headers:
                    detected[field] = normalized_headers[alias]
                    break

        return detected

    @staticmethod
    def parse_integer(value):
        """Convert a value to an integer safely."""

        try:
            if value is None or str(value).strip() == "":
                return None

            return int(float(str(value).strip()))

        except (ValueError, TypeError, OverflowError):
            return None

    @staticmethod
    def normalize_protocol(value):
        """Normalize protocol names."""

        if not value:
            return "UNKNOWN"

        return str(value).strip().upper()

    def normalize_packet(self, row, columns, row_number):
        """Convert one CSV row into a standard packet record."""

        def get_value(field):
            column = columns.get(field)

            if not column:
                return None

            value = row.get(column)

            if value is None:
                return None

            value = str(value).strip()

            return value if value else None

        packet = {
            "packet_number": self.parse_integer(get_value("number")),
            "timestamp": get_value("time"),
            "source_ip": get_value("source"),
            "destination_ip": get_value("destination"),
            "protocol": self.normalize_protocol(get_value("protocol")),
            "length": self.parse_integer(get_value("length")),
            "source_port": self.parse_integer(get_value("source_port")),
            "destination_port": self.parse_integer(
                get_value("destination_port")
            ),
            "info": get_value("info"),
            "row_number": row_number,
            "raw": dict(row)
        }

        return packet

    def parse(self, file_path):
        """
        Parse a Wireshark CSV file.

        Returns normalized packets and parsing metadata.
        """

        self.warnings = []

        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(f"CSV file not found: {path}")

        if path.suffix.lower() != ".csv":
            raise ValueError("Only CSV files are supported.")

        if path.stat().st_size == 0:
            raise ValueError("The uploaded CSV file is empty.")

        packets = []

        with path.open(
            "r",
            encoding="utf-8-sig",
            newline=""
        ) as csv_file:

            sample = csv_file.read(8192)
            csv_file.seek(0)

            try:
                dialect = csv.Sniffer().sniff(
                    sample,
                    delimiters=",;\t"
                )
            except csv.Error:
                dialect = csv.excel

            reader = csv.DictReader(
                csv_file,
                dialect=dialect
            )

            if not reader.fieldnames:
                raise ValueError("CSV headers could not be detected.")

            columns = self.detect_columns(reader.fieldnames)

            required = ["source", "destination", "protocol"]

            missing = [
                field for field in required
                if field not in columns
            ]

            if missing:
                raise ValueError(
                    "Required columns are missing: "
                    + ", ".join(missing)
                )

            for row_number, row in enumerate(reader, start=2):

                if not row or not any(
                    value and str(value).strip()
                    for value in row.values()
                    if value is not None
                ):
                    continue

                if None in row:
                    self.warnings.append(
                        f"Row {row_number}: Extra CSV fields detected."
                    )

                packet = self.normalize_packet(
                    row,
                    columns,
                    row_number
                )

                packets.append(packet)

        if not packets:
            self.warnings.append("No packet records were found.")

        return {
            "filename": path.name,
            "total_packets": len(packets),
            "detected_columns": columns,
            "packets": packets,
            "warnings": self.warnings
        }