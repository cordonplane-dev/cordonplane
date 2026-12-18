import type { Metadata } from "next";
import "@fontsource-variable/geist";
import "./globals.css";
import { Console } from "./console";
import { AgentProvider } from "./playground/session";

export const metadata: Metadata = { title: "CordonPlane | Security console" };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <AgentProvider>
          <Console>{children}</Console>
        </AgentProvider>
      </body>
    </html>
  );
}
