#!/usr/bin/env python3
"""Register (or remove) a kiosk's location for the phone's location check.

Stores one circular geofence in the stack's Amazon Location Service collection:
ID = the kiosk's Cognito sub, centre = the shop's coordinates, radius 200 m
(docs/TECHNICAL_REFERENCE.md §4c). The kiosk's sub is printed by `cargo run -- login` (KIOSK_SUB=...).

This changes AWS (one geofence): run it only with the stack owner's OK.
Use the print shop's coordinates, never a person's home.

Usage:
  python scripts/register_kiosk_location.py --outputs outputs.json --kiosk-sub <sub> --lat 12.9756 --lng 77.6050
  python scripts/register_kiosk_location.py --outputs outputs.json --kiosk-sub <sub> --delete
"""

import argparse
import json
import sys

import boto3

REGION = "ap-south-1"


def _collection_from_outputs(path: str, stack: str) -> str:
    data = json.load(open(path))[stack]
    return next(v for k, v in data.items() if "GeofenceCollectionName" in k)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--outputs", required=True, help="cdk --outputs-file JSON (e.g. outputs.json)")
    ap.add_argument("--stack", default="ShredPrintStack", help="stack name inside the outputs file")
    ap.add_argument("--kiosk-sub", required=True, help="the kiosk's Cognito sub")
    ap.add_argument("--lat", type=float)
    ap.add_argument("--lng", type=float)
    ap.add_argument("--radius", type=float, default=200.0, help="metres (default 200)")
    ap.add_argument("--delete", action="store_true", help="remove this kiosk's geofence")
    args = ap.parse_args()

    collection = _collection_from_outputs(args.outputs, args.stack)
    geo = boto3.client("location", region_name=REGION)
    if args.delete:
        geo.batch_delete_geofence(CollectionName=collection, GeofenceIds=[args.kiosk_sub])
        print(f"Removed kiosk geofence from {collection}")
        return 0
    if args.lat is None or args.lng is None or not (-90 <= args.lat <= 90 and -180 <= args.lng <= 180):
        ap.error("--lat (-90..90) and --lng (-180..180) are required")
    if not (10 <= args.radius <= 5000):
        ap.error("--radius must be 10..5000 metres")
    geo.put_geofence(
        CollectionName=collection,
        GeofenceId=args.kiosk_sub,
        Geometry={"Circle": {"Center": [args.lng, args.lat], "Radius": args.radius}},
    )
    print(f"Registered kiosk geofence ({args.radius:.0f} m) in {collection}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
