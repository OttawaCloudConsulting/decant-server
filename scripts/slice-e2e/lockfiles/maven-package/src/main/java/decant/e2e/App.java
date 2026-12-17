// SPDX-License-Identifier: AGPL-3.0-or-later

package decant.e2e;

import com.google.common.base.Joiner;

public class App {
    public static void main(String[] args) {
        System.out.println(Joiner.on(' ').join(args));
    }
}
