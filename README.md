# MITRE D3FEND™ Navigator

![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)

A community-driven, client-side web application designed to mirror the utility of the official ATT&CK Navigator, specifically built for the [MITRE D3FEND™](https://d3fend.mitre.org/) framework. 

**[View the Live Demo](https://WhosWho32.github.io/d3fend-navigator/)**

## Overview
The D3FEND Navigator allows security professionals and researchers to dynamically explore, manipulate, and annotate the D3FEND matrix. It provides a visual canvas for mapping defensive countermeasures, scoring techniques, importing ATT&CK layers, and exporting data for reporting or D3FEND CAD workflows. The application runs entirely client-side in your browser, with optional read-only lookups against the public MITRE D3FEND API during ATT&CK imports.

<img width="1919" height="914" alt="image" src="https://github.com/user-attachments/assets/e0bbc053-5b1b-41bc-9499-fd321543c91b" />
<img width="1919" height="916" alt="image" src="https://github.com/user-attachments/assets/440b0aa2-7ccc-43c0-bdda-e2b4079cd5d2" />
<img width="1919" height="888" alt="image" src="https://github.com/user-attachments/assets/a3f5bf90-1890-4383-8647-d3321a4db84b" />
<img width="1919" height="914" alt="image" src="https://github.com/user-attachments/assets/17942083-a31f-4533-b551-6176c3ad698a" />


## Key Features
- **Interactive Tactical Matrix & Official Links:** Full support for the D3FEND ontology (Model, Harden, Detect, Isolate, Deceive, Evict, Restore) in a responsive grid, with a direct link icon on every technique cell pointing to its official documentation page on `d3fend.mitre.org`.
- **ATT&CK Navigator Import (Inverse Defense Map):** Upload an ATT&CK Navigator JSON layer to automatically generate an inverse D3FEND defense map using the live MITRE D3FEND API (with an offline fallback for common techniques). Countermeasures are scored by coverage count and accompanied by a summary of any unmapped ATT&CK IDs.
- **Digital Artifact Picker:** Filter and select one or more D3FEND digital artifacts to either bulk-select their mapped defensive techniques on the current layer or generate a new scored heatmap layer.
- **Pre-built Templates:** Instantly load foundational defense architectures like "Ransomware Baseline" and "Zero Trust Architecture," complete with strategic annotations and pre-configured scores.
- **Dynamic Color Engine:** Adjust Low/High gradient colors and score bounds in Layer Controls to recalculate all scored techniques across the matrix in real time.
- **Multi-Layer Management:** Create and manage multiple independent defense layers in a tabbed interface (e.g., "Current State" vs. "Target State"), protected by a confirmation prompt when closing tabs with unsaved work.
- **Scoring, Inline Annotations & Wipe Data:** Score techniques (0–100) for automatic gradient coloring, and right-click (or long-press on mobile) any cell to add comments and references. Comments display directly inside cells below the technique name (toggleable in Layer Controls), and a confirmation-guarded **Wipe Data** button clears scores, colors, and annotations for selected techniques in one click.
- **Mobile & Touch Optimized:** Responsive layout with horizontally scrollable controls, a **Multi-Select Mode** toggle for keyboard-less bulk selection, and native long-press support for context menus.
- **Smart Search:** Search by technique ID or name. Matched techniques highlight in yellow, and collapsed columns glow to indicate hidden matches.
- **Collapsible Tactic Columns:** Collapse full tactic columns into compact vertical bars with a color-coded mini-map of hidden scored techniques.
- **Consolidated Export Menu & Imports:**
  - **JSON:** Save and restore Navigator layer files locally.
  - **D3FEND CAD (.json):** Export layers in D3FEND CAD-compatible JSON format and re-import CAD JSON files directly into the Navigator.
  - **CSV:** Generate spreadsheet-ready reports of all scored and annotated techniques.
  - **SVG / PNG:** Export high-resolution images of your matrix (collapsed columns automatically expand during export for complete documentation).

## Local Development
To run this project locally, ensure you have [Node.js](https://nodejs.org/) installed, then follow these steps:

1. Clone the repository:
   ```bash
   git clone https://github.com/WhosWho32/d3fend-navigator.git
   ```
2. Navigate to the project directory:
   ```bash
   cd d3fend-navigator
   ```
3. Install dependencies:
   ```bash
   npm install
   ```
4. Start the Vite development server:
   ```bash
   npm run dev
   ```

## Legal & Disclaimer
This is an unofficial community tool. **D3FEND™** and **ATT&CK®** are trademarks of The MITRE Corporation. This project is not affiliated with, endorsed by, or sponsored by The MITRE Corporation.
