NetGhost: Passive Reconnaissance Framework v1.0

 Core Features

NetGhost integrates several high-impact modules into a unified dashboard:

 CT Log Mining: Enumerates subdomains via Certificate Transparency logs (crt.sh).
 DNS Forensics: Deep analysis of SPF, DMARC, DKIM, and CAA records.
 Wayback Intel: Mines historical snapshots for exposed admin panels and sensitive URLs.
 Header Audit: Detects missing security headers and server technology fingerprints.
 ASN / BGP Intelligence: Full routing intelligence including BGP prefixes and registry data.
 Shodan Integration: Correlates exposed ports and banners via Shodan's global database.
 Topology Mapping: Visualizes network graphs showing subdomain clusters and IP relationships.
 Exposure Scoring: Provides a composite 0-100 attack surface score with prioritized remediation.

Technology Stack

Frontend: [React.js / Next.js] with Tailwind CSS for the dark-mode "Ghost" UI.
Visualizations: D3.js or Chart.js for the Exposure Gauge and Topology Map.
Backend: [Node.js / Python FastAPI] to handle API orchestration.
Integrations: Shodan API, BinaryEdge, Censys, and crt.sh.

Getting Started

 Prerequisites
* Node.js (v18+)
* API Keys for Shodan (Optional but recommended for full functionality)

Installation
1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/NetGhost.git
   cd NetGhost
   ```
2. **Install dependencies**
   ```bash
   npm install
   ```
3. **Set up environment variables**
   Create a `.env` file in the root directory:
   ```env
   SHODAN_API_KEY=your_key_here
   ```
4. **Run the development server**
   ```bash
   npm run dev
   ```

Dashboard Overview

NetGhost provides a "Single Pane of Glass" view:

Target Configuration: Quick-start module selection (DNS, WHOIS, Wayback, etc.).
Scan History: Persistent tracking of previous targets and their risk scores.
Risk Breakdown: Real-time categorization of misconfigurations and exposures.


Legal Disclaimer

Note: NetGhost is intended for authorized security auditing and educational purposes only. Users must confirm written authorization to assess a target before initiating a scan. The developers assume no liability for misuse of this tool.
