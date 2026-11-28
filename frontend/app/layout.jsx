import "./globals.css";

export const metadata = {
  title: "Aegis-SIEM Dashboard",
  description: "Live incidents, response status and evidence integrity",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
