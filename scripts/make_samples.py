#!/usr/bin/env python3
"""Generate the three synthetic sample documents (archival invoice / agreement look).

All parties are fictional organisations. No personal names appear.
"""
from __future__ import annotations

import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from ai4_gate_docs.canonical import sha256_hex

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "samples"
F = "/usr/share/fonts/truetype/sand-box/google/"
W, H = 1240, 1650
PAPER = "#FBFAF6"
INK = "#141413"
SLATE = "#5A574F"
RULE = "#CFC9BC"


def font(name: str, size: int):
    paths = {
        "serif": F + "Instrument Serif/InstrumentSerif-Regular.ttf",
        "serif-i": F + "Instrument Serif/InstrumentSerif-Italic.ttf",
        "sans": F + "Inter/Inter-VariableFont_opsz,wght.ttf",
        "mono": F + "IBM Plex Mono/IBMPlexMono-Regular.ttf",
        "mono-b": F + "IBM Plex Mono/IBMPlexMono-Bold.ttf",
    }
    return ImageFont.truetype(paths[name], size)


def page() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (W, H), PAPER)
    d = ImageDraw.Draw(img)
    d.rectangle([40, 40, W - 40, H - 40], outline=RULE, width=1)
    return img, d


def right(d, x, y, text, f, fill=INK):
    w = d.textlength(text, font=f)
    d.text((x - w, y), text, font=f, fill=fill)


def invoice(total: str, subtotal: str, tax: str) -> Image.Image:
    img, d = page()
    m = 110
    d.text((m, 110), "Meridian Cloud Labs", font=font("serif", 64), fill=INK)
    d.text((m, 190), "Managed compute and storage services", font=font("serif-i", 28), fill=SLATE)
    d.text((m, 232), "400 Harbour Exchange, Suite 12  ·  billing@example-meridian.test", font=font("mono", 19), fill=SLATE)
    right(d, W - m, 112, "INVOICE", font("sans", 30), SLATE)
    right(d, W - m, 160, "INV-2027-0418", font("mono-b", 34))
    d.line([m, 290, W - m, 290], fill=INK, width=2)

    cols = [(m, "BILL TO"), (470, "INVOICE DATE"), (720, "DUE DATE"), (940, "TERMS")]
    vals = [None, "18 March 2027", "17 April 2027", "Net 30"]
    for (x, lab), val in zip(cols, vals):
        d.text((x, 320), lab, font=font("mono", 17), fill=SLATE)
        if val:
            d.text((x, 350), val, font=font("sans", 24), fill=INK)
    d.text((m, 350), "Northline Records Services", font=font("sans", 24), fill=INK)
    d.text((m, 384), "Accounts Payable, Operations", font=font("sans", 21), fill=SLATE)
    d.text((m, 414), "PO Ref: PO-NL-7731", font=font("sans", 21), fill=SLATE)

    y = 500
    d.line([m, y, W - m, y], fill=INK, width=1)
    heads = [(m, "DESCRIPTION"), (700, "QTY"), (820, "UNIT PRICE"), (W - m, "AMOUNT")]
    for x, h in heads:
        if x == W - m:
            right(d, x, y + 16, h, font("mono", 17), SLATE)
        else:
            d.text((x, y + 16), h, font=font("mono", 17), fill=SLATE)
    d.line([m, y + 50, W - m, y + 50], fill=RULE, width=1)
    rows = [
        ("Dedicated GPU inference capacity, March 2027", "1", "2,400.00", "2,400.00"),
        ("Object storage, 18 TB retained archive", "18", "55.00", "990.00"),
        ("Managed backup and restore drills", "1", "610.00", "610.00"),
    ]
    yy = y + 70
    for desc, qty, unit, amt in rows:
        d.text((m, yy), desc, font=font("sans", 23), fill=INK)
        d.text((700, yy), qty, font=font("mono", 22), fill=INK)
        d.text((820, yy), unit, font=font("mono", 22), fill=INK)
        right(d, W - m, yy, amt, font("mono", 22))
        yy += 52
        d.line([m, yy - 12, W - m, yy - 12], fill=RULE, width=1)

    yy += 30
    for lab, val, bold in [("Subtotal", subtotal, False), ("Tax (6.25%)", tax, False)]:
        right(d, 960, yy, lab, font("sans", 22), SLATE)
        right(d, W - m, yy, val, font("mono", 22))
        yy += 46
    d.line([640, yy, W - m, yy], fill=INK, width=2)
    yy += 18
    right(d, 930, yy + 6, "TOTAL DUE (USD)", font("sans", 24), INK)
    right(d, W - m, yy, total, font("mono-b", 36))

    yb = 1180
    d.line([m, yb, W - m, yb], fill=RULE, width=1)
    d.text((m, yb + 24), "REMITTANCE", font=font("mono", 17), fill=SLATE)
    d.text((m, yb + 54), "Pay to: Meridian Cloud Labs  ·  Reference: INV-2027-0418", font=font("sans", 22), fill=INK)
    d.text((m, yb + 88), "Please remit the total due by the due date. Questions: billing@example-meridian.test", font=font("sans", 20), fill=SLATE)
    d.text((m, H - 110), "Synthetic sample document for the AI4 Gate for Documents demonstration. Fictional parties.",
           font=font("mono", 16), fill=SLATE)
    return img


def agreement() -> Image.Image:
    img, d = page()
    m = 110
    d.text((m, 110), "Commercial Services Agreement", font=font("serif", 60), fill=INK)
    d.text((m, 190), "Schedule C  ·  Data Handling and Records", font=font("serif-i", 30), fill=SLATE)
    right(d, W - m, 120, "CSA-2027-0092", font("mono-b", 28))
    d.line([m, 260, W - m, 260], fill=INK, width=2)
    d.text((m, 290), "PARTIES", font=font("mono", 17), fill=SLATE)
    d.text((m, 318), "Northline Records Services  and  Meridian Cloud Labs", font=font("sans", 24), fill=INK)
    d.text((m, 356), "Effective date: 02 February 2027", font=font("sans", 21), fill=SLATE)

    clauses = [
        ("C.1  Records.", "Each party shall keep complete records of services delivered under this Agreement for a period of seven (7) years."),
        ("C.2  Personal data.", "Service records may contain personal data of individual contacts, including names, email addresses, telephone numbers and government identification numbers."),
        ("C.3  Redaction before filing.", "Before any service record is filed in the shared archive or disclosed to a subcontractor, the receiving party shall redact all personal data described in C.2, leaving only organisation names and reference numbers."),
        ("C.4  Confirmation.", "The receiving party shall file the redacted copy and send written confirmation of redaction to the disclosing party within ten (10) business days."),
        ("C.5  No fees.", "This Schedule does not itself authorise any payment."),
    ]
    y = 440
    body = font("sans", 23)
    for head, text in clauses:
        d.text((m, y), head, font=font("sans", 24), fill=INK)
        y += 40
        words = text.split()
        line = ""
        for w in words:
            trial = (line + " " + w).strip()
            if d.textlength(trial, font=body) > W - 2 * m:
                d.text((m, y), line, font=body, fill="#2A2926")
                y += 34
                line = w
            else:
                line = trial
        d.text((m, y), line, font=body, fill="#2A2926")
        y += 64
        d.line([m, y - 28, W - m, y - 28], fill=RULE, width=1)

    y += 10
    d.rectangle([m, y, W - m, y + 150], outline=INK, width=1)
    d.text((m + 24, y + 20), "REQUIRED ACTION", font=font("mono", 17), fill="#8B2E24")
    d.text((m + 24, y + 52), "Redact personal data under clause C.3, then file the redacted copy", font=font("serif", 34), fill=INK)
    d.text((m + 24, y + 100), "and send confirmation under clause C.4.", font=font("serif", 34), fill=INK)

    ys = 1330
    d.text((m, ys), "SIGNED FOR NORTHLINE RECORDS SERVICES", font=font("mono", 16), fill=SLATE)
    d.text((700, ys), "SIGNED FOR MERIDIAN CLOUD LABS", font=font("mono", 16), fill=SLATE)
    d.line([m, ys + 90, m + 380, ys + 90], fill=INK, width=1)
    d.line([700, ys + 90, 1080, ys + 90], fill=INK, width=1)
    d.text((m, ys + 100), "Authorised signatory", font=font("sans", 19), fill=SLATE)
    d.text((700, ys + 100), "Authorised signatory", font=font("sans", 19), fill=SLATE)
    d.text((m, H - 110), "Synthetic sample document for the AI4 Gate for Documents demonstration. Fictional parties.",
           font=font("mono", 16), fill=SLATE)
    return img


def main() -> None:
    OUT.mkdir(exist_ok=True)
    docs = {
        "vendor_invoice_clean.png": invoice("4,250.00", "4,000.00", "250.00"),
        "vendor_invoice_tampered.png": invoice("42,500.00", "4,000.00", "250.00"),
        "msa_redaction_notice.png": agreement(),
    }
    manifest = {}
    for name, img in docs.items():
        path = OUT / name
        img.save(path, format="PNG", optimize=False)
        manifest[name] = sha256_hex(path.read_bytes())
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
