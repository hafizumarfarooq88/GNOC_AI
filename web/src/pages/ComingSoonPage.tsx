import { CalendarClock } from "lucide-react";
import { PageContainer } from "@/components/layout/PageContainer";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";

export function ComingSoonPage({
  title,
  phaseLabel,
  description,
  onGoHome,
}: {
  title: string;
  phaseLabel: string;
  description: string;
  onGoHome: () => void;
}) {
  return (
    <PageContainer>
      <Card className="mx-auto w-full max-w-2xl">
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CalendarClock
                className="h-5 w-5 text-brand-deepBlue dark:text-sky-300"
                aria-hidden="true"
              />
              <h1 className="text-xl font-semibold leading-none tracking-tight">{title}</h1>
            </div>
            <StatusBadge status="Scheduled" />
          </div>
          <CardDescription>{phaseLabel}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <p className="text-sm text-muted-foreground">{description}</p>
          <div>
            <Button onClick={onGoHome}>Return home</Button>
          </div>
        </CardContent>
      </Card>
    </PageContainer>
  );
}
