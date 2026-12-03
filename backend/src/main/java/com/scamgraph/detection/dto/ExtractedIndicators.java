package com.scamgraph.detection.dto;

import java.util.List;

/**
 * Immutable result of indicator extraction from a raw text string.
 *
 * <p>All lists are non-null and de-duplicated (order-preserving insertion order).
 * String values are already normalised:
 * <ul>
 *   <li>URLs      — lowercased, trailing punctuation stripped</li>
 *   <li>Domains   — lowercased, {@code www.} prefix stripped</li>
 *   <li>Phones    — E.164 format, e.g. {@code +919876543210}</li>
 *   <li>UPI IDs   — lowercased</li>
 *   <li>IPs       — as-is dotted-decimal</li>
 * </ul>
 * </p>
 */
public record ExtractedIndicators(
    List<String> urls,
    List<String> domains,
    List<String> phones,
    List<String> upiIds,
    List<String> ips,
    List<String> shortenedDomains   // subset of domains that are URL-shorteners
) {
    /** Convenience: returns true when every list is empty. */
    public boolean isEmpty() {
        return urls.isEmpty() && domains.isEmpty() && phones.isEmpty()
            && upiIds.isEmpty() && ips.isEmpty();
    }
}
