// SPDX-License-Identifier: AGPL-3.0-or-later

// The Maven oracle for scripts/vercmp-crosscheck: ComparableVersion from maven-artifact, the
// class that OSV's Maven ranges are written against. Java runs it as a source file, with a Maven
// installation's lib directory on the classpath for maven-artifact and Gson:
//
//   java -cp '<maven home>/lib/*' scripts/vercmp-crosscheck/oracle.java
//
// It reads one JSON request on stdin and writes one JSON answer on stdout, like oracle.js.
//
//   {"op": "valid", "versions": [s...]}           -> {"valid": [bool...]}
//   {"op": "compare", "lists": [[s...]...]}       -> {"signs": ["<=>..."...]}
//   {"op": "contains", "jobs": [{set, versions}]} -> {"answers": ["TFE..."...]}
//
// compare gives, for each list, the sign of a.compareTo(b) for every pair a = list[i],
// b = list[j] with i < j, in the order (0,1), (0,2), ..., (1,2), ... The order is not
// transitive, so there is no sort: what a sort returns depends on which pairs it compares.
//
// A contains answer is T when an exact version or a range holds the version, otherwise E when
// the range sets both a fixed and a last affected version, otherwise F. Every string is a
// version to ComparableVersion.

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.maven.artifact.versioning.ComparableVersion;

public class Oracle {
    private static final Map<String, ComparableVersion> parsed = new HashMap<>();

    private static ComparableVersion parse(String s) {
        return parsed.computeIfAbsent(s, ComparableVersion::new);
    }

    public static void main(String[] args) throws Exception {
        JsonObject req = JsonParser.parseReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))
                .getAsJsonObject();
        JsonObject res = new JsonObject();
        switch (req.get("op").getAsString()) {
            case "valid" -> res.add("valid", valid(req.getAsJsonArray("versions")));
            case "compare" -> res.add("signs", compare(req.getAsJsonArray("lists")));
            case "contains" -> res.add("answers", contains(req.getAsJsonArray("jobs")));
            default -> throw new IllegalArgumentException("unknown op " + req.get("op"));
        }
        res.addProperty("maven_artifact", ComparableVersion.class.getPackage().getImplementationVersion());
        res.addProperty("java", System.getProperty("java.version"));
        Gson gson = new GsonBuilder().disableHtmlEscaping().create();
        try (Writer w = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8))) {
            gson.toJson(res, w);
        }
    }

    private static JsonArray valid(JsonArray versions) {
        JsonArray out = new JsonArray();
        for (JsonElement e : versions) {
            boolean ok;
            try {
                new ComparableVersion(e.getAsString());
                ok = true;
            } catch (RuntimeException ex) {
                ok = false;
            }
            out.add(ok);
        }
        return out;
    }

    private static JsonArray compare(JsonArray lists) {
        JsonArray out = new JsonArray();
        for (JsonElement l : lists) {
            List<ComparableVersion> vs = new ArrayList<>();
            for (JsonElement e : l.getAsJsonArray()) {
                vs.add(parse(e.getAsString()));
            }
            StringBuilder sb = new StringBuilder(vs.size() * (vs.size() - 1) / 2);
            for (int i = 0; i < vs.size(); i++) {
                for (int j = i + 1; j < vs.size(); j++) {
                    sb.append("<=>".charAt(Integer.signum(vs.get(i).compareTo(vs.get(j))) + 1));
                }
            }
            out.add(sb.toString());
        }
        return out;
    }

    private static JsonArray contains(JsonArray jobs) {
        JsonArray out = new JsonArray();
        for (JsonElement j : jobs) {
            JsonObject job = j.getAsJsonObject();
            JsonObject set = job.getAsJsonObject("set");
            StringBuilder sb = new StringBuilder();
            for (JsonElement v : job.getAsJsonArray("versions")) {
                sb.append(answer(set, parse(v.getAsString())));
            }
            out.add(sb.toString());
        }
        return out;
    }

    private static char answer(JsonObject set, ComparableVersion v) {
        if (set.has("All") && set.get("All").getAsBoolean()) {
            return 'T';
        }
        for (String e : strings(set, "Exact")) {
            if (v.compareTo(parse(e)) == 0) {
                return 'T';
            }
        }
        boolean unknown = false;
        if (set.has("Ranges") && set.get("Ranges").isJsonArray()) {
            for (JsonElement r : set.getAsJsonArray("Ranges")) {
                char got = inRange(v, r.getAsJsonObject());
                if (got == 'T') {
                    return 'T';
                }
                unknown |= got == 'E';
            }
        }
        return unknown ? 'E' : 'F';
    }

    private static char inRange(ComparableVersion v, JsonObject r) {
        String introduced = string(r, "Introduced"), fixed = string(r, "Fixed"), last = string(r, "LastAffected");
        if (!fixed.isEmpty() && !last.isEmpty()) {
            return 'E';
        }
        if (!introduced.isEmpty() && v.compareTo(parse(introduced)) < 0) {
            return 'F';
        }
        String hi = fixed.isEmpty() ? last : fixed;
        if (!hi.isEmpty()) {
            int c = v.compareTo(parse(hi));
            if (c > 0 || (c == 0 && !fixed.isEmpty())) {
                return 'F';
            }
        }
        return 'T';
    }

    private static String string(JsonObject o, String key) {
        JsonElement e = o.get(key);
        return e == null || e.isJsonNull() ? "" : e.getAsString();
    }

    private static List<String> strings(JsonObject o, String key) {
        List<String> out = new ArrayList<>();
        JsonElement e = o.get(key);
        if (e != null && e.isJsonArray()) {
            for (JsonElement x : e.getAsJsonArray()) {
                out.add(x.getAsString());
            }
        }
        return out;
    }
}
