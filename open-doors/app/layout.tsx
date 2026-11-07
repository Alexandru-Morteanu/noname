import type { Metadata } from "next";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "@fontsource/instrument-serif/400.css";
import "@fontsource/instrument-serif/400-italic.css";
import "./globals.css";
import { Shell } from "@/components/Shell";
import { AppProvider } from "@/lib/client/app-context";

export const metadata: Metadata = {
  title: "Open Doors · Close the doors for a safe house",
  description: "See which doors are open on your home network, understand them, close them, and prove it with a new scan.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="ro" className="od-dark h-full" suppressHydrationWarning>
      <body className="min-h-full">
        <AppProvider>
          <Shell>{children}</Shell>
        </AppProvider>
      </body>
    </html>
  );
}
