package com.scamgraph.common.util;

import java.util.regex.Pattern;

/**
 * Masks phone numbers for public display.
 * Input:  +919876543210  or  +91-98765-43210
 * Output: +91-98XXX-XX210
 */
public final class PhoneMaskUtil {

    private static final Pattern DIGIT_STRIP = Pattern.compile("[^+\\d]");

    private PhoneMaskUtil() {}

    public static String mask(String phone) {
        if (phone == null || phone.isBlank()) return phone;
        String digits = DIGIT_STRIP.matcher(phone).replaceAll("");
        int len = digits.length();
        if (len < 7) {
            // too short to mask meaningfully — redact all but last 2
            return digits.substring(0, Math.max(0, len - 2)).replaceAll("\\d", "X")
                   + digits.substring(Math.max(0, len - 2));
        }
        // keep prefix (+cc), mask middle 5, keep last 3
        String prefix  = digits.substring(0, len - 8);
        String masked  = "XXXXX";
        String suffix  = digits.substring(len - 3);
        return prefix + "-" + masked + "-XX" + suffix;
    }
}
