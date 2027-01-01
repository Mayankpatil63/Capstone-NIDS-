export interface ReasonItem {
  label: string;
  value: string;
  suffix?: string;
  description: string;
}

export interface ReasonsToSwitchProps {
  heading?: string;
  reasons?: ReasonItem[];
}

export default function ReasonsToSwitch(props: ReasonsToSwitchProps): JSX.Element;
