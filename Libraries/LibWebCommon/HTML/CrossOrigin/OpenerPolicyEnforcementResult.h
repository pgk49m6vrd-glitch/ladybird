/*
 * Copyright (c) 2022, Andreas Kling <andreas@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Optional.h>
#include <AK/String.h>
#include <AK/Utf16String.h>
#include <AK/Vector.h>
#include <LibURL/Origin.h>
#include <LibURL/URL.h>
#include <LibWebCommon/HTML/CrossOrigin/OpenerPolicy.h>

namespace Web::HTML {

enum class COOPViolationReportDisposition : u8 {
    Enforce,
    Reporting,
};

enum class COOPViolationReportType : u8 {
    NavigationToResponse,
    NavigationFromResponse,
};

// https://html.spec.whatwg.org/multipage/origin.html#coop-violation-reporting
struct COOPViolationReport {
    COOPViolationReportDisposition disposition { COOPViolationReportDisposition::Enforce };
    COOPViolationReportType type { COOPViolationReportType::NavigationToResponse };
    Utf16String reporting_endpoint;
    String effective_policy;
    URL::URL report_url;
    Optional<String> previous_response_url;
    Optional<String> next_response_url;
    Optional<String> referrer;

    bool operator==(COOPViolationReport const&) const = default;
};

// https://html.spec.whatwg.org/multipage/origin.html#coop-enforcement-result
struct OpenerPolicyEnforcementResult {
    // A boolean needs a browsing context group switch, initially false.
    bool needs_a_browsing_context_group_switch { false };

    // A boolean would need a browsing context group switch due to report-only, initially false.
    bool would_need_a_browsing_context_group_switch_due_to_report_only { false };

    // A URL url.
    URL::URL url;

    // An origin origin.
    URL::Origin origin;

    // An opener policy.
    OpenerPolicy opener_policy;

    // A boolean current context is navigation source.
    bool current_context_is_navigation_source { false };

    // Violation reports generated while enforcing opener policy across this navigation.
    Vector<COOPViolationReport> violation_reports {};
};

}
