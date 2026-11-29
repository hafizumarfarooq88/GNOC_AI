import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import type { IntegrationCardView } from "./api";

export interface IntegrationCardProps {
  card: IntegrationCardView;
  canManage: boolean;
  onConfigure: (provider: string) => void;
}

export function IntegrationCard({ card, canManage, onConfigure }: IntegrationCardProps) {
  return (
    <Card className={card.configurable ? undefined : "bg-muted/40"}>
      <CardHeader className="pb-3">
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1">
            <CardTitle className="text-base">{card.display_name}</CardTitle>
            <CardDescription className="text-xs">{card.description}</CardDescription>
          </div>
          <StatusBadge status={card.status} />
        </div>
      </CardHeader>

      <CardContent className="space-y-1.5 pb-3 text-xs text-muted-foreground">
        {card.summary && (
          <p className="truncate font-mono text-foreground" title={card.summary}>
            {card.summary}
          </p>
        )}
        {card.phase_note && <p>{card.phase_note}</p>}
        {card.read_only_reason && !card.configurable && <p>{card.read_only_reason}</p>}
        {card.token_expires_on && <p>Token expires: {card.token_expires_on}</p>}
      </CardContent>

      <CardFooter className="pt-0">
        {card.configurable ? (
          <Button
            type="button"
            size="sm"
            variant={canManage ? "default" : "outline"}
            onClick={() => onConfigure(card.provider)}
          >
            {canManage ? "Configure" : "View settings"}
          </Button>
        ) : (
          <span className="text-xs font-medium text-muted-foreground">Read-only</span>
        )}
      </CardFooter>
    </Card>
  );
}
