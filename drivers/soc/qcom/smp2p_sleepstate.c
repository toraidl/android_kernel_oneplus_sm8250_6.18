// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tell the sensor DSP (SLPI) whether the application processor sleeps.
 *
 * The outbound smp2p entry "sleepstate" holds the "AP awake" bit. It is
 * cleared before system suspend and set again after resume. When a wakeup
 * sensor has an event, the SLPI signals the inbound entry "sleepstate_see",
 * and the AP stays awake long enough for the sensor HAL to read it.
 */
#include <linux/bits.h>
#include <linux/interrupt.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/pm_wakeup.h>
#include <linux/soc/qcom/smem_state.h>
#include <linux/suspend.h>

#define SLEEPSTATE_WAKE_MS	200

struct smp2p_sleepstate {
	struct qcom_smem_state *state;
	struct wakeup_source *ws;
	struct notifier_block nb;
	u32 awake;
};

static int smp2p_sleepstate_pm(struct notifier_block *nb, unsigned long event,
			       void *unused)
{
	struct smp2p_sleepstate *s = container_of(nb, struct smp2p_sleepstate, nb);

	if (event == PM_SUSPEND_PREPARE)
		qcom_smem_state_update_bits(s->state, s->awake, 0);
	else if (event == PM_POST_SUSPEND)
		qcom_smem_state_update_bits(s->state, s->awake, s->awake);

	return NOTIFY_DONE;
}

static irqreturn_t smp2p_sleepstate_irq(int irq, void *data)
{
	struct smp2p_sleepstate *s = data;

	__pm_wakeup_event(s->ws, SLEEPSTATE_WAKE_MS);

	return IRQ_HANDLED;
}

static int smp2p_sleepstate_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct smp2p_sleepstate *s;
	unsigned int bit;
	int irq, ret;

	s = devm_kzalloc(dev, sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;

	s->state = devm_qcom_smem_state_get(dev, NULL, &bit);
	if (IS_ERR(s->state))
		return dev_err_probe(dev, PTR_ERR(s->state),
				     "failed to get the sleepstate entry\n");
	s->awake = BIT(bit);

	irq = platform_get_irq(pdev, 0);
	if (irq < 0)
		return irq;

	s->ws = wakeup_source_register(dev, "smp2p-sleepstate");
	if (!s->ws)
		return -ENOMEM;

	qcom_smem_state_update_bits(s->state, s->awake, s->awake);

	s->nb.notifier_call = smp2p_sleepstate_pm;
	s->nb.priority = INT_MAX;
	ret = register_pm_notifier(&s->nb);
	if (ret)
		goto err_ws;

	ret = request_threaded_irq(irq, NULL, smp2p_sleepstate_irq,
				   IRQF_ONESHOT | IRQF_TRIGGER_RISING,
				   "smp2p_sleepstate", s);
	if (ret)
		goto err_nb;

	platform_set_drvdata(pdev, s);

	return 0;

err_nb:
	unregister_pm_notifier(&s->nb);
err_ws:
	wakeup_source_unregister(s->ws);
	return ret;
}

static void smp2p_sleepstate_remove(struct platform_device *pdev)
{
	struct smp2p_sleepstate *s = platform_get_drvdata(pdev);

	free_irq(platform_get_irq(pdev, 0), s);
	unregister_pm_notifier(&s->nb);
	wakeup_source_unregister(s->ws);
}

static const struct of_device_id smp2p_sleepstate_match[] = {
	{ .compatible = "qcom,smp2p-sleepstate" },
	{ }
};
MODULE_DEVICE_TABLE(of, smp2p_sleepstate_match);

static struct platform_driver smp2p_sleepstate_driver = {
	.probe = smp2p_sleepstate_probe,
	.remove = smp2p_sleepstate_remove,
	.driver = {
		.name = "smp2p_sleepstate",
		.of_match_table = smp2p_sleepstate_match,
	},
};
module_platform_driver(smp2p_sleepstate_driver);

MODULE_DESCRIPTION("AP sleep state for the Qualcomm sensor DSP");
MODULE_LICENSE("GPL");
