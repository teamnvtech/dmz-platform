import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AttackPath } from "../components/AttackPath";
import { SeverityBadge, Table, Td } from "../components/ui";

describe("ui primitives", () => {
  it("renders a severity badge", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("critical")).toBeInTheDocument();
  });
  it("shows an empty state", () => {
    render(<Table head={["A"]} empty><tr><Td>x</Td></tr></Table>);
    expect(screen.getByText(/no data|nothing|no results/i)).toBeInTheDocument();
  });
});

describe("AttackPath", () => {
  it("renders every hop with its evidence type", () => {
    render(
      <AttackPath
        steps={[
          { from: "internet", to: "web-01", ports: [443], evidence_type: "configured", confidence: "high", reference: { rule: "outside_in:1" } },
          { from: "web-01", to: "db-01", ports: [5432], evidence_type: "observed", confidence: "high", reference: {},
            vulnerabilities: [{ finding_id: "f1", title: "PostgreSQL RCE", cve: "CVE-2099-0001", severity: "critical" }] },
        ]}
      />,
    );
    expect(screen.getAllByText(/web-01/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/db-01/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/CVE-2099-0001/).length).toBeGreaterThan(0);
  });
});
